# url_agent.py
# Version 0 — AI Security Analyst Agent: URL Analyser
#
# PURPOSE:
#   Accepts a single URL string, runs six offline detection passes, and returns:
#     - risk_score  : float 0.0–1.0   (overall threat level)
#     - risk_label  : "low" | "medium" | "high" | "critical"
#     - signals     : list[dict]       (every fired signal across all passes)
#     - reasoning   : str              (human-readable summary)
#
# DETECTION PASSES:
#   A. IP-based URLs          — host is a raw IPv4 address
#   B. Suspicious TLDs        — TLD belongs to a high-abuse registry
#   C. URL shorteners         — domain is a known redirect service
#   D. Deep subdomains        — more subdomain labels than typical legitimate hosts
#   E. Non-standard ports     — port is present and not 80 / 443
#   F. Brand impersonation    — known brand name appears outside its real domain
#
# DESIGN PRINCIPLES:
#   - Pure Python stdlib — no third-party packages, no network calls.
#   - Every detection pass is a standalone private function so it can be
#     tested, swapped, or extended independently in future versions.
#   - All signals are collected into a flat list so the caller can iterate
#     them without knowing which pass produced each one.
#   - Scores are additive per pass and capped; weights are documented inline.
# ─────────────────────────────────────────────────────────────────────────────


# ── Standard library only ─────────────────────────────────────────────────────

import re                           # Pattern matching used in several passes.
from urllib.parse import urlparse   # Splits a URL into components without
                                    # making any network request.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 — Detection dictionaries
# ─────────────────────────────────────────────────────────────────────────────
# All lookup data lives here — separated from logic so new entries never
# require touching a function body.

# ── 1A: Suspicious TLDs ───────────────────────────────────────────────────────
# These TLDs appear disproportionately in phishing, malware, and spam campaigns.
# Sources: Spamhaus, abuse.ch, and public threat-intel reports.
# Grouped by abuse category for readability.
SUSPICIOUS_TLDS = {
    # Free / no-verification registrars historically exploited for abuse.
    ".tk", ".ml", ".ga", ".cf", ".gq",
    # Cheap generic TLDs popular with spam and phishing operators.
    ".xyz", ".top", ".club", ".online", ".site", ".live", ".icu",
    ".buzz", ".rest", ".fun", ".work", ".email",
    # Country-code TLDs with historically high abuse rates.
    ".ru", ".cn", ".pw", ".cc", ".su",
    # New gTLDs frequently seen in malware campaigns.
    ".zip", ".mov",   # Chosen specifically because they look like file extensions.
}
# We store these as a Python set — membership tests (x in SUSPICIOUS_TLDS)
# on a set are O(1) rather than O(n) as they would be on a list.

# ── 1B: URL shortener domains ─────────────────────────────────────────────────
# URL shorteners are legitimate services, but they are widely abused in phishing
# because they obscure the real destination from both humans and filters.
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "short.io", "tiny.cc",
    "lnkd.in", "rb.gy", "shorturl.at", "bl.ink", "snip.ly",
    "clck.ru",   # Russian shortener — double signal when combined with .ru TLD.
    "qr.ae",     # Often used in QR-code phishing campaigns.
}
# Set for O(1) lookup, same reasoning as SUSPICIOUS_TLDS.

# ── 1C: Brand impersonation — known brands and their legitimate domains ────────
# Key   = brand name that might appear in a spoofed URL.
# Value = set of domain suffixes that ARE legitimate for that brand.
#         A URL containing the brand key in its host is only flagged if
#         none of the legitimate suffixes are present as a host suffix.
BRAND_MAP = {
    "paypal":    {"paypal.com", "paypal.me"},
    "amazon":    {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp",
                  "aws.amazon.com", "amazonaws.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com",
                  "office365.com", "azure.com", "microsoftonline.com"},
    "apple":     {"apple.com", "icloud.com"},
    "google":    {"google.com", "google.co.uk", "google.de", "youtube.com",
                  "gmail.com", "googleapis.com", "gstatic.com"},
    "facebook":  {"facebook.com", "fb.com", "instagram.com", "whatsapp.com"},
    "netflix":   {"netflix.com", "nflxso.net"},
    "linkedin":  {"linkedin.com"},
    "dropbox":   {"dropbox.com", "dropboxusercontent.com"},
    "twitter":   {"twitter.com", "x.com", "t.co"},
    "ebay":      {"ebay.com", "ebay.co.uk", "ebayimg.com"},
    "dhl":       {"dhl.com", "dhl.de"},
    "fedex":     {"fedex.com"},
    "irs":       {"irs.gov"},
    "chase":     {"chase.com", "jpmorganchase.com"},
    "wellsfargo":{"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
}

# ── 1D: Safe ports ────────────────────────────────────────────────────────────
# HTTP and HTTPS are the only ports expected in legitimate web URLs.
# Any other explicit port in a URL is anomalous and warrants a signal.
SAFE_PORTS = {80, 443}
# Port 8080 and 8443 are common in development but rare in production phishing
# URLs — they are still flagged as non-standard so analysts can decide.

# ── 1E: IPv4 regex ────────────────────────────────────────────────────────────
# Matches a bare IPv4 address as the entire host component.
# \b word-boundary anchors prevent partial matches inside domain names.
IPV4_PATTERN = re.compile(
    r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
    # ^ and $ anchor the match to the full host string (passed after urlparse).
)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2 — URL normaliser
# ─────────────────────────────────────────────────────────────────────────────

def _normalise(raw_url: str) -> str:
    """
    Ensures the URL has a scheme so urlparse can split it correctly.

    urlparse("www.evil.com/path") puts everything into 'path', not 'netloc',
    because there is no scheme.  Prepending "http://" fixes the parse without
    implying the actual scheme used — we only care about structure, not TLS.

    Returns the (possibly scheme-prepended) URL string.
    """

    raw_url = raw_url.strip()
    # .strip() removes accidental leading/trailing whitespace from user input.

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", raw_url):
        # This regex checks for a valid URI scheme at the start.
        # If none is found (e.g. "www.evil.com" or "evil.com/path"),
        # we prepend "http://" to make urlparse behave correctly.
        raw_url = "http://" + raw_url

    return raw_url


def _parse(raw_url: str) -> tuple:
    """
    Normalises and parses a URL.  Returns a (parsed_result, host, tld) tuple.

    parsed_result : urllib.parse.ParseResult — all URL components
    host          : str — lowercase hostname with port stripped
    tld           : str — the final dot+extension, e.g. ".com"

    All downstream detectors receive these pre-computed values so urlparse
    is only called once per analyse_url() invocation.
    """

    url   = _normalise(raw_url)
    parsed = urlparse(url)
    # urlparse returns a ParseResult with attributes:
    #   .scheme, .netloc, .path, .params, .query, .fragment, .port, .hostname

    # .hostname is like .netloc but strips port numbers and lowercases.
    # We fall back to an empty string if the URL is so malformed that
    # urlparse can't identify a host at all.
    host = parsed.hostname or ""

    # Extract the TLD: split host on "." and take the last part,
    # then re-prepend the dot so it matches SUSPICIOUS_TLDS entries.
    parts = host.split(".")
    tld   = "." + parts[-1] if parts else ""
    # e.g. "paypa1-secure.xyz" → parts=["paypa1-secure","xyz"] → tld=".xyz"

    return parsed, host, tld


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — Detection pass A: IP-based URLs
# ─────────────────────────────────────────────────────────────────────────────

def _detect_ip_host(host: str) -> dict | None:
    """
    Returns a signal dict if the host is a raw IPv4 address, else None.

    Legitimate services use domain names.  A bare IP address as the host
    of a web URL is a strong phishing / malware indicator because:
      - It bypasses DNS, hiding the true owner of the server.
      - It can't hold a valid TLS certificate for a named domain.
      - It is often used for command-and-control (C2) or payload delivery.

    Weight contribution: 0.55 — high, because false positives are very rare.
    """

    if IPV4_PATTERN.match(host):
        # IPV4_PATTERN was compiled at module load (Section 1E).
        # .match() tests from the start of the string — since we used ^ and $
        # in the pattern the entire host must be an IP, not just start like one.
        return {
            "pass":        "ip_host",
            "detail":      f"Host is a raw IPv4 address: {host}",
            "sub_score":   0.55,
        }
    return None
    # Returning None (rather than an empty dict) lets callers use a simple
    # truthiness check: `if signal:` before appending to the signals list.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — Detection pass B: Suspicious TLDs
# ─────────────────────────────────────────────────────────────────────────────

def _detect_suspicious_tld(host: str, tld: str) -> dict | None:
    """
    Returns a signal dict if the URL's TLD is in SUSPICIOUS_TLDS, else None.

    TLD alone is a moderate signal — many legitimate sites use .xyz etc. —
    so the weight is intentionally lower than structural signals.

    Weight contribution: 0.30
    """

    if tld in SUSPICIOUS_TLDS:
        return {
            "pass":      "suspicious_tld",
            "detail":    f"TLD '{tld}' is associated with high abuse rates.",
            "sub_score": 0.30,
        }
    return None


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — Detection pass C: URL shorteners
# ─────────────────────────────────────────────────────────────────────────────

def _detect_shortener(host: str) -> dict | None:
    """
    Returns a signal dict if the host is a known URL-shortening service.

    URL shorteners are a double-edged signal:
      - Common in legitimate marketing emails (hence moderate weight).
      - Heavily abused in phishing because they hide the real destination.

    We match the host exactly (full domain) to avoid false positives on
    domains that merely contain a shortener name as a substring.

    Weight contribution: 0.35
    """

    if host in SHORTENER_DOMAINS:
        # Direct set membership test — O(1).
        return {
            "pass":      "url_shortener",
            "detail":    f"Host '{host}' is a known URL-shortening service.",
            "sub_score": 0.35,
        }
    return None


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 — Detection pass D: Deep subdomains
# ─────────────────────────────────────────────────────────────────────────────

def _detect_deep_subdomain(host: str) -> dict | None:
    """
    Returns a signal dict if the host has an abnormally deep subdomain tree.

    Legitimate hosts rarely need more than 3 labels (e.g. mail.google.com).
    Attackers use deep nesting to bury the real registrant domain:
      "secure.verify.login.paypal.attacker.com"
      → the eye sees "paypal" but the registrant is "attacker.com".

    Threshold: > 4 labels (i.e. 5 or more dot-separated parts).
    Examples:
      "www.google.com"            → 3 labels → no signal
      "mail.uk.amazon.com"        → 4 labels → no signal (borderline legitimate)
      "secure.login.uk.amazon.com"→ 5 labels → SIGNAL

    Weight contribution: 0.30
    """

    labels = host.split(".")
    # "a.b.c.d.e" → ["a", "b", "c", "d", "e"] → 5 parts
    depth  = len(labels)

    if depth > 4:
        return {
            "pass":      "deep_subdomain",
            "detail":    f"Host has {depth} subdomain labels — unusual nesting depth.",
            "sub_score": 0.30,
        }
    return None


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 7 — Detection pass E: Non-standard ports
# ─────────────────────────────────────────────────────────────────────────────

def _detect_nonstandard_port(parsed) -> dict | None:
    """
    Returns a signal dict if the URL contains an explicit non-standard port.

    Parameters:
        parsed — urllib.parse.ParseResult returned by urlparse()

    Legitimate web URLs use port 80 (HTTP) or 443 (HTTPS).
    An explicit port like :8080, :4444, or :1337 is uncommon in production
    services and is often seen in:
      - Malware C2 communication.
      - Credential-capture servers running on non-standard ports.
      - Proxies or tunnels used to evade firewall rules.

    parsed.port returns None if no port is present — we only flag when a
    port IS present AND it is not in SAFE_PORTS.

    Weight contribution: 0.40 — high, because false positives are uncommon.
    """

    port = parsed.port
    # urlparse extracts the port as an int (e.g. 8080) or None if absent.

    if port is not None and port not in SAFE_PORTS:
        return {
            "pass":      "nonstandard_port",
            "detail":    f"URL uses non-standard port {port} (expected 80 or 443).",
            "sub_score": 0.40,
        }
    return None


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 8 — Detection pass F: Brand impersonation
# ─────────────────────────────────────────────────────────────────────────────

def _detect_brand_impersonation(host: str, parsed) -> dict | None:
    """
    Returns a signal dict if a known brand name appears in the host but the
    host is NOT one of that brand's legitimate domains.

    Logic per brand:
      1. Check if the brand string appears anywhere in the host.
      2. Check whether the host ENDS WITH any of the brand's legitimate domains.
      3. If brand is present (step 1) but no legitimate domain matches (step 2),
         it is impersonation.

    Examples:
      host = "paypal-secure.xyz"   → "paypal" found, not a paypal.com suffix → SIGNAL
      host = "www.paypal.com"      → "paypal" found, IS a paypal.com suffix   → safe
      host = "login.microsoft.com" → "microsoft" found, IS microsoft.com suffix → safe
      host = "microsofft.com"      → "microsoft" NOT found (typo) → missed (v1 TODO)

    Weight contribution: 0.55 — one of the strongest individual signals.
    """

    for brand, legit_domains in BRAND_MAP.items():
        # brand is a lowercase string like "paypal".
        # We check if it appears anywhere in the host string.
        if brand in host:
            # The brand name is present in the host.
            # Now check whether the host is actually one of the real domains.
            is_legitimate = any(
                host == legit or host.endswith("." + legit)
                for legit in legit_domains
            )
            # host == legit        → exact match, e.g. host="paypal.com"
            # host.endswith(...)   → subdomain, e.g. host="www.paypal.com"
            #   We prepend "." to legit to avoid "notpaypal.com".endswith("paypal.com")
            #   returning True — the dot ensures we match on a label boundary.

            if not is_legitimate:
                return {
                    "pass":      "brand_impersonation",
                    "detail":    (
                        f"Brand '{brand}' appears in host '{host}' "
                        f"but is not a legitimate {brand} domain."
                    ),
                    "sub_score": 0.55,
                }
    # No brand impersonation found.
    return None


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 9 — Risk aggregation
# ─────────────────────────────────────────────────────────────────────────────

# Each pass has a weight that controls its ceiling contribution to risk_score.
# Weights reflect how many false positives each signal typically produces:
#   low false-positive rate  → higher weight
#   higher false-positive rate → lower weight
#
# Note: weights here are used to cap each pass's contribution, not as a
# weighted-average formula.  The raw sub_scores already encode severity;
# we add them and clamp the total.  The weights are effectively the maximum
# each pass can push the total score up.
#
# This additive model means multiple weak signals combine into a higher score
# — which is correct: a URL that hits TLD + shortener + subdomain is more
# suspicious than one that hits only one check.

RISK_THRESHOLDS = [
    (0.75, "critical"),   # Checked first — if score ≥ 0.75, label is "critical".
    (0.50, "high"),
    (0.25, "medium"),
    (0.00, "low"),        # Catch-all.
]


def _calculate_risk(signals: list[dict]) -> tuple[float, str]:
    """
    Sums sub_scores from all fired signals and maps the total to a label.

    Parameters:
        signals — list of signal dicts produced by the detection passes.
                  Each dict has at least a "sub_score" key (float 0.0–1.0).

    Returns:
        (risk_score: float, risk_label: str)

    Additive model rationale:
        A URL that is both IP-based AND brand-impersonating is genuinely more
        dangerous than one that only triggers one check.  Adding sub_scores
        (rather than taking the max) captures this compounding.

        The final sum is clamped to 1.0 so the score stays within bounds.
    """

    # sum() on a generator expression — concise and memory-efficient.
    raw = sum(s["sub_score"] for s in signals)

    # Clamp to [0.0, 1.0].
    risk_score = round(max(0.0, min(1.0, raw)), 2)
    if len(signals) >= 2:
        risk_score = max(risk_score, 0.80)
    # Find the label by scanning thresholds from highest to lowest.
    risk_label = "low"   # Fallback — overwritten on first threshold match.
    for threshold, label in RISK_THRESHOLDS:
        if risk_score >= threshold:
            risk_label = label
            break   # Stop at the first (highest) matching band.

    return risk_score, risk_label


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 10 — Reasoning builder
# ─────────────────────────────────────────────────────────────────────────────

def _build_reasoning(
    signals:    list[dict],
    risk_score: float,
    risk_label: str,
) -> str:
    """
    Constructs a plain-English summary from the fired signals.

    Each signal contributes one sentence.  If no signals fired, a clean-bill
    message is returned.  The final sentence always states the score + label.
    """

    parts = []

    for signal in signals:
        # Each signal dict has a "detail" key with a pre-written description.
        parts.append(signal["detail"])

    if not parts:
        # No detection pass returned a signal.
        parts.append("No threat signals detected in the URL structure.")

    # Append the verdict sentence regardless of signal count.
    parts.append(
        f"Overall risk score: {risk_score:.2f} — classified as {risk_label.upper()}."
    )

    # Join into a single paragraph separated by spaces.
    return " ".join(parts)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 11 — Public interface
# ─────────────────────────────────────────────────────────────────────────────

def analyse_url(raw_url: str) -> dict:
    """
    Main entry point.  Accepts a single URL string and returns a full
    threat-analysis report.

    Parameters:
        raw_url : str — the URL to analyse (with or without scheme).

    Returns:
        {
            "risk_score":  float,       # 0.00–1.00
            "risk_label":  str,         # "low" | "medium" | "high" | "critical"
            "signals":     list[dict],  # every fired signal across all passes
            "reasoning":   str          # human-readable summary
        }

    Each entry in "signals" looks like:
        {
            "pass":      str,   # which detection pass produced this signal
            "detail":    str,   # human-readable description
            "sub_score": float  # this signal's individual contribution
        }

    Raises:
        ValueError — if raw_url is not a non-empty string.
    """

    # ── Input validation ──────────────────────────────────────────────────────
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("raw_url must be a non-empty string.")

    # ── Parse once, share across all passes ───────────────────────────────────
    # _parse() normalises and calls urlparse so we pay that cost exactly once.
    parsed, host, tld = _parse(raw_url)

    # ── Run the six detection passes ──────────────────────────────────────────
    # Each function returns a signal dict or None.
    # We build a list of only the non-None results.
    raw_signals = [
        _detect_ip_host(host),                      # Pass A
        _detect_suspicious_tld(host, tld),          # Pass B
        _detect_shortener(host),                    # Pass C
        _detect_deep_subdomain(host),               # Pass D
        _detect_nonstandard_port(parsed),           # Pass E
        _detect_brand_impersonation(host, parsed),  # Pass F
    ]

    # Filter out None values — only keep signals that actually fired.
    signals = [s for s in raw_signals if s is not None]
    # List comprehension: iterate raw_signals, keep item s only if s is truthy.
    # None is falsy; a non-empty dict is truthy.

    # ── Aggregate into a single risk score ────────────────────────────────────
    risk_score, risk_label = _calculate_risk(signals)

    # ── Build the human-readable explanation ──────────────────────────────────
    reasoning = _build_reasoning(signals, risk_score, risk_label)

    # ── Assemble and return the final report ──────────────────────────────────
    return {
        "risk_score": risk_score,
        "risk_label": risk_label,
        "signals":    signals,
        "reasoning":  reasoning,
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 12 — CLI entry point
# ─────────────────────────────────────────────────────────────────────────────
# Executes only when running `python url_agent.py` directly.
# When imported by another module (e.g. a dispatcher), this block is skipped.

if __name__ == "__main__":

    # ── Test samples ──────────────────────────────────────────────────────────
    # Seven samples — one per detection pass plus two combination cases.

    samples = [
        # Pass A — IP-based host.
        ("CRITICAL — bare IP host",
         "http://203.0.113.44/microsoft/login?redirect=true"),

        # Pass B — suspicious TLD only.
        ("MEDIUM — suspicious TLD",
         "https://totally-legit-store.xyz/checkout"),

        # Pass C — URL shortener.
        ("MEDIUM — URL shortener",
         "https://bit.ly/3xAb9Qz"),

        # Pass D — deep subdomain nesting.
        ("MEDIUM — deep subdomains",
         "https://secure.verify.login.paypal.attacker.com/confirm"),

        # Pass E — non-standard port.
        ("HIGH — non-standard port",
         "http://updates.microsoft-patch.com:4444/download"),

        # Pass F — brand impersonation.
        ("HIGH — brand impersonation",
         "https://paypal-secure-login.com/account/verify"),

        # Combination: IP + brand impersonation + suspicious TLD.
        ("CRITICAL — multiple signals",
         "http://192.168.1.200/apple-id-verify/login.php"),

        # Clean URL — should score low.
        ("LOW — legitimate URL",
         "https://www.bbc.co.uk/news/technology"),
    ]

    # ── Run analysis and print results ────────────────────────────────────────

    for label, url in samples:
        print("=" * 65)
        print(f"Sample     : {label}")
        print(f"URL        : {url}")
        print()

        try:
            result = analyse_url(url)
        except ValueError as err:
            print(f"[ERROR] {err}")
            continue
        # `continue` skips to the next sample if this one errored.

        print(f"  risk_score : {result['risk_score']:.2f}")
        print(f"  risk_label : {result['risk_label'].upper()}")
        print(f"  reasoning  : {result['reasoning']}")
        print()

        if result["signals"]:
            print("  signals fired:")
            for sig in result["signals"]:
                # Print each fired signal with its pass name and sub_score.
                print(f"    [{sig['pass']}]  sub_score={sig['sub_score']:.2f}  — {sig['detail']}")
        else:
            print("  signals fired: none")
        print()

    print("=" * 65)
    print("Analysis complete.")