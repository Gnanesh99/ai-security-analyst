# email_agent.py
# Version 0 — AI Security Analyst Agent: Email Analyser
#
# PURPOSE:
#   Accepts a raw email string (headers + body, or body only),
#   runs three offline detection passes, and returns:
#     - risk_score      : float 0.0–1.0  (overall threat level)
#     - risk_label      : "low" | "medium" | "high" | "critical"
#     - urgency         : dict  (matched phrases + sub-score)
#     - suspicious_links: dict  (matched URLs + sub-score)
#     - credential_harvest: dict (matched phrases + sub-score)
#     - reasoning       : str   (human-readable summary)
#
# DESIGN PRINCIPLES:
#   - Pure Python stdlib — no third-party packages, no network calls.
#   - Every detection pass is a standalone private function so it can be
#     tested, swapped, or extended independently in future versions.
#   - Scores are additive and capped; weights are documented inline.
# ─────────────────────────────────────────────────────────────────────────────


# ── Standard library only ─────────────────────────────────────────────────────

import re       # Pattern matching for all three detection passes.
import json     # Used only in the __main__ block to pretty-print results.
from urllib.parse import urlparse
# urlparse splits a URL into components (scheme, netloc, path, …)
# without making any network request.  We use it to inspect link structure.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 — Detection dictionaries
# ─────────────────────────────────────────────────────────────────────────────
# All pattern lists live here so they are easy to extend without touching
# any logic.  Each entry is a raw regex string; re.IGNORECASE is applied
# at call-time so patterns stay readable.

# ── 1A: Urgency language ──────────────────────────────────────────────────────
# Phishing emails manufacture panic to override the reader's critical thinking.
# Each pattern targets a distinct urgency tactic.
URGENCY_PATTERNS = [
    r"\burgent\b",                          # The word "urgent" as a whole word.
    r"\bimmediately\b",                     # "act immediately", "respond immediately"
    r"\bwithin\s+\d+\s*(hours?|minutes?)\b",# "within 24 hours", "within 10 minutes"
    r"\baction\s+required\b",              # Classic IT-impersonation opener.
    r"\byour\s+account\s+(will\s+be\s+)?(suspended|terminated|closed|locked)\b",
    r"\bverify\s+your\s+account\b",        # Soft urgency + credential harvest combo.
    r"\bact\s+now\b",                       # Direct imperative.
    r"\bdo\s+not\s+ignore\b",              # Negative-consequence framing.
    r"\blast\s+(chance|warning|notice)\b", # Scarcity / finality language.
    r"\byour\s+(password|access)\s+(has\s+)?(expired|expir)",
    r"\bunusual\s+(sign.?in|activity|login)\b",  # Security-alert impersonation.
    r"\bwe\s+detected\b",                  # "We detected suspicious activity"
    r"\bfailure\s+to\s+(comply|respond|verify)\b",
    r"\bsuspicious\s+activity\b",
    r"\bsecurity\s+alert\b",
]

# ── 1B: Suspicious link indicators ───────────────────────────────────────────
# We test extracted URLs against these patterns plus structural heuristics
# (see _analyse_links()).  Patterns here match URL strings directly.
SUSPICIOUS_LINK_PATTERNS = [
    r"https?://\d{1,3}(?:\.\d{1,3}){3}",   # Bare IP address as host — never legitimate mail.
    r"https?://[^/\s]*@",                   # Credentials embedded in URL: http://user@evil.com
    r"bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rebrand\.ly",
    # URL shorteners hide the real destination — a classic phishing technique.
    r"[^/\s]{50,}",                         # Excessively long URLs (>50 chars) used to obscure path.
    r"(secure|login|verify|update|confirm|account|banking|paypal|ebay|amazon|microsoft|apple|google)"
    r"[^/\s]*\.(xyz|top|club|online|site|live|tk|ml|ga|cf|gq)",
    # Brand name + cheap/free TLD — a textbook phishing domain pattern.
    r"\.ru/|\.cn/|\.tk/",                   # High-abuse ccTLDs appearing in a link path.
    r"https?://[^/\s]*-[^/\s]*\.(com|net|org)/",
    # Hyphenated look-alike domains: "paypa1-secure.com", "amazon-support.net"
    r"[0-9a-f]{16,}",                       # Long hex strings in URLs suggest token/tracking abuse.
]

# ── 1C: Credential harvesting phrases ────────────────────────────────────────
# These phrases directly solicit sensitive information.
CREDENTIAL_PATTERNS = [
    r"\benter\s+your\s+(password|username|email|credentials|pin|ssn|social\s+security)\b",
    r"\bconfirm\s+your\s+(identity|password|account|details|information)\b",
    r"\bprovide\s+your\s+(details|information|credentials|password)\b",
    r"\bupdate\s+your\s+(payment|billing|credit\s+card|account)\s+(information|details)\b",
    r"\bclick\s+(here|below|the\s+link)\s+(to\s+)?(verify|confirm|update|reset|access)\b",
    r"\bsign\s+in\s+to\s+(verify|confirm|restore|unlock)\b",
    r"\byour\s+(credit\s+card|card\s+number|cvv|billing)\b",
    r"\bbank\s+account\s+(number|details|information)\b",
    r"\bsocial\s+security\s+number\b",
    r"\bdate\s+of\s+birth\b",              # PII collection signal.
    r"\bmother'?s?\s+maiden\s+name\b",     # Security-question harvesting.
    r"\bvalidate\s+your\b",                # "validate your account/identity"
    r"\breactivate\s+your\b",              # "reactivate your account"
    r"\bunlock\s+your\s+account\b",
    r"\bwe\s+need\s+to\s+verify\b",
]


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2 — Helper: extract URLs from text
# ─────────────────────────────────────────────────────────────────────────────

def _extract_urls(text: str) -> list[str]:
    """
    Returns every URL-like string found in `text`.

    We look for:
      - http:// and https:// links
      - ftp:// links
      - www. prefixed strings (no scheme)

    Returns a list of raw URL strings (may include trailing punctuation
    that urlparse will handle gracefully).
    """

    # This pattern covers the common URL forms seen in email bodies.
    # \S+ matches any non-whitespace sequence after the prefix —
    # greedy but safe because emails don't embed spaces inside URLs.
    url_pattern = r"(?:https?://|ftp://|www\.)\S+"

    # re.findall returns a list of all non-overlapping matches.
    # re.IGNORECASE handles "HTTP://" and "Www." variants.
    return re.findall(url_pattern, text, re.IGNORECASE)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — Detection pass A: Urgency language
# ─────────────────────────────────────────────────────────────────────────────

def _detect_urgency(text: str) -> dict:
    """
    Scans `text` for urgency language patterns.

    Returns:
        {
            "matches":   list[str],  # each unique phrase that matched
            "count":     int,        # total number of distinct patterns matched
            "sub_score": float       # 0.0–1.0 contribution to overall risk
        }

    Scoring rationale:
        - First match   → 0.30  (one urgency phrase is already suspicious)
        - Each additional match adds 0.12, capped at 1.0.
        - Cap ensures urgency alone can't produce a "critical" risk by itself;
          it needs other signals to push the overall score that high.
    """

    matches = []  # Will hold the actual text fragments that triggered a match.

    for pattern in URGENCY_PATTERNS:
        # re.search scans through the string looking for any location where
        # the pattern produces a match — we don't need the full string to match.
        # re.IGNORECASE makes "URGENT" and "urgent" equivalent.
        found = re.search(pattern, text, re.IGNORECASE)
        if found:
            # found.group(0) is the exact substring that matched the pattern.
            matches.append(found.group(0).strip())

    count = len(matches)

    if count == 0:
        sub_score = 0.0
    else:
        # 0.30 base + 0.12 per additional match beyond the first.
        sub_score = 0.30 + (count - 1) * 0.12

    # Clamp to [0.0, 1.0] — min/max is the idiomatic Python clamp.
    sub_score = max(0.0, min(1.0, sub_score))

    return {
        "matches":   matches,
        "count":     count,
        "sub_score": round(sub_score, 2),
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — Detection pass B: Suspicious links
# ─────────────────────────────────────────────────────────────────────────────

def _detect_suspicious_links(text: str) -> dict:
    """
    Extracts all URLs from `text` and evaluates each one for suspicious
    structural and pattern-based signals.

    Returns:
        {
            "urls_found":       list[str],   # all URLs extracted from text
            "flagged_urls":     list[dict],  # each flagged URL + reasons
            "flagged_count":    int,
            "sub_score":        float        # 0.0–1.0
        }

    Each entry in flagged_urls looks like:
        { "url": "...", "reasons": ["reason1", "reason2"] }

    Scoring rationale:
        - Each flagged URL adds 0.35 to the sub_score.
        - Multiple flags on one URL add 0.10 per extra flag (beyond first).
        - Cap at 1.0.
    """

    urls = _extract_urls(text)
    # _extract_urls() returns raw strings; we'll parse each one below.

    flagged_urls = []  # Accumulates dicts for each URL that triggered signals.
    raw_score = 0.0    # Running tally before capping.

    for url in urls:
        reasons = []  # Flags raised for this specific URL.

        # ── Pattern-based checks ──────────────────────────────────────────────
        for pattern in SUSPICIOUS_LINK_PATTERNS:
            if re.search(pattern, url, re.IGNORECASE):
                # We store the pattern itself as the reason — readable enough
                # for a v0 agent; v1 could map patterns to friendly messages.
                reasons.append(f"pattern match: {pattern[:40]}")
                # [:40] truncates the pattern string for cleaner output.

        # ── Structural checks via urlparse ────────────────────────────────────
        try:
            parsed = urlparse(url)
            # urlparse splits: scheme, netloc (host+port), path, params, query, fragment

            host = parsed.netloc.lower()
            # .lower() normalises for all comparisons below.

            # Check 1: Does the visible link text differ from the actual domain?
            # In plain-text emails we can't detect this, but we CAN detect if
            # a URL contains a well-known brand name in the PATH while the HOST
            # is something unrelated — a classic mislead.
            known_brands = ["paypal", "amazon", "microsoft", "apple", "google",
                            "facebook", "netflix", "dropbox", "linkedin"]
            for brand in known_brands:
                # Brand in path/query but NOT in the host → spoofed path trick.
                if brand in parsed.path.lower() or brand in parsed.query.lower():
                    if brand not in host:
                        reasons.append(f"brand '{brand}' in path but not in host")

            # Check 2: Subdomain depth > 3 is unusual for legitimate mail.
            # "secure.login.verify.attacker.com" has 4 labels before the TLD.
            host_parts = host.split(".")
            # split(".") on "mail.google.com" gives ["mail", "google", "com"] → 3 parts.
            if len(host_parts) > 4:
                reasons.append(f"deep subdomain nesting ({len(host_parts)} labels)")

            # Check 3: Port number in URL is unusual for legitimate email links.
            if parsed.port and parsed.port not in (80, 443):
                # Port 80 = HTTP, 443 = HTTPS — anything else is suspicious.
                reasons.append(f"non-standard port: {parsed.port}")

        except ValueError:
            # urlparse can raise ValueError on badly malformed URLs.
            # We note the parse failure as a signal rather than crashing.
            reasons.append("malformed URL (parse error)")

        # ── Accumulate score for this URL ─────────────────────────────────────
        if reasons:
            flagged_urls.append({"url": url, "reasons": reasons})
            # Base penalty per flagged URL.
            raw_score += 0.35
            # Extra penalty for each additional flag beyond the first.
            raw_score += (len(reasons) - 1) * 0.10

    sub_score = max(0.0, min(1.0, raw_score))
    # max/min clamp ensures the value is in [0.0, 1.0].

    return {
        "urls_found":    urls,
        "flagged_urls":  flagged_urls,
        "flagged_count": len(flagged_urls),
        "sub_score":     round(sub_score, 2),
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — Detection pass C: Credential harvesting
# ─────────────────────────────────────────────────────────────────────────────

def _detect_credential_harvesting(text: str) -> dict:
    """
    Scans `text` for phrases that solicit sensitive information.

    Returns:
        {
            "matches":   list[str],  # matched phrases
            "count":     int,
            "sub_score": float       # 0.0–1.0
        }

    Scoring rationale:
        - First match   → 0.40  (a single harvest phrase is a strong signal)
        - Each additional match adds 0.15, capped at 1.0.
        - Credential harvesting is weighted higher than urgency because
          legitimate emails very rarely ask for passwords or SSNs outright.
    """

    matches = []

    for pattern in CREDENTIAL_PATTERNS:
        found = re.search(pattern, text, re.IGNORECASE)
        if found:
            matches.append(found.group(0).strip())

    count = len(matches)

    if count == 0:
        sub_score = 0.0
    else:
        sub_score = 0.40 + (count - 1) * 0.15

    sub_score = max(0.0, min(1.0, sub_score))

    return {
        "matches":   matches,
        "count":     count,
        "sub_score": round(sub_score, 2),
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 — Risk aggregation
# ─────────────────────────────────────────────────────────────────────────────

# Weights control how much each detection pass contributes to the overall score.
# They must sum to 1.0 — this makes the final score a proper weighted average.
WEIGHT_URGENCY     = 0.20   # Urgency alone is common in legitimate marketing mail.
WEIGHT_LINKS       = 0.45   # Suspicious links are the strongest individual signal.
WEIGHT_CREDENTIALS = 0.35   # Harvest phrases are rare in legitimate email.

# Thresholds map a numeric score to a human-readable label.
RISK_THRESHOLDS = [
    (0.75, "critical"),  # Checked first — if score >= 0.75, label is "critical".
    (0.50, "high"),
    (0.25, "medium"),
    (0.00, "low"),       # Catch-all — any score >= 0.00 is at least "low".
]


def _calculate_risk(urgency: dict, links: dict, credentials: dict) -> tuple[float, str]:
    """
    Combines the three sub-scores into a single risk_score and risk_label.

    Parameters:
        urgency     — output of _detect_urgency()
        links       — output of _detect_suspicious_links()
        credentials — output of _detect_credential_harvesting()

    Returns:
        (risk_score: float, risk_label: str)

    Formula:
        risk_score = (urgency.sub_score     * WEIGHT_URGENCY)
                   + (links.sub_score       * WEIGHT_LINKS)
                   + (credentials.sub_score * WEIGHT_CREDENTIALS)
    """

    # Weighted sum — each sub_score is already in [0.0, 1.0].
    raw = (
        urgency["sub_score"]     * WEIGHT_URGENCY
        + links["sub_score"]     * WEIGHT_LINKS
        + credentials["sub_score"] * WEIGHT_CREDENTIALS
    )

    # Clamp the final score to [0.0, 1.0].
    risk_score = max(0.0, min(1.0, raw))
    risk_score = round(risk_score, 2)
    # Escalation rules
    if links["flagged_count"] > 0 and credentials["count"] > 0:
        risk_score = max(risk_score, 0.80)

    if links["flagged_count"] > 0 and urgency["count"] >= 5:
        risk_score = max(risk_score, 0.75)
    # Determine label by iterating thresholds from highest to lowest.
    # The first threshold the score meets or exceeds is the label.
    risk_label = "low"   # Fallback — will be overwritten by the loop.
    for threshold, label in RISK_THRESHOLDS:
        if risk_score >= threshold:
            risk_label = label
            break
        # break exits the loop as soon as we find the right band.

    return risk_score, risk_label


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 7 — Reasoning builder
# ─────────────────────────────────────────────────────────────────────────────

def _build_reasoning(
    urgency: dict,
    links: dict,
    credentials: dict,
    risk_score: float,
    risk_label: str,
) -> str:
    """
    Constructs a plain-English summary of why the email received its score.
    Each active signal contributes a sentence; inactive signals are silent.
    """

    parts = []
    # We'll join the parts list into a single string at the end.

    # ── Urgency sentence ──────────────────────────────────────────────────────
    if urgency["count"] > 0:
        # Grab up to 3 example phrases to keep the message concise.
        examples = ", ".join(f'"{m}"' for m in urgency["matches"][:3])
        parts.append(
            f"Urgency language detected ({urgency['count']} signal(s): {examples})."
        )

    # ── Links sentence ────────────────────────────────────────────────────────
    if links["flagged_count"] > 0:
        parts.append(
            f"{links['flagged_count']} suspicious link(s) found out of "
            f"{len(links['urls_found'])} total URL(s)."
        )

    # ── Credentials sentence ──────────────────────────────────────────────────
    if credentials["count"] > 0:
        examples = ", ".join(f'"{m}"' for m in credentials["matches"][:3])
        parts.append(
            f"Credential-harvesting language detected ({credentials['count']} "
            f"signal(s): {examples})."
        )

    # ── No signals ────────────────────────────────────────────────────────────
    if not parts:
        parts.append("No significant threat signals detected.")

    # ── Final verdict sentence ────────────────────────────────────────────────
    parts.append(
        f"Overall risk score: {risk_score:.2f} — classified as {risk_label.upper()}."
    )

    # Join all sentences with a space into one paragraph.
    return " ".join(parts)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 8 — Public interface
# ─────────────────────────────────────────────────────────────────────────────

def analyse_email(raw_email: str) -> dict:
    """
    Main entry point.  Accepts a raw email string and returns a full
    threat-analysis report.

    Parameters:
        raw_email : str — the complete email text (headers + body, or body only).

    Returns:
        {
            "risk_score":         float,       # 0.00–1.00
            "risk_label":         str,         # "low" | "medium" | "high" | "critical"
            "reasoning":          str,         # human-readable summary
            "urgency":            dict,        # sub-analysis from _detect_urgency()
            "suspicious_links":   dict,        # sub-analysis from _detect_suspicious_links()
            "credential_harvest": dict         # sub-analysis from _detect_credential_harvesting()
        }

    Raises:
        ValueError — if raw_email is not a non-empty string.
    """

    # ── Input validation ──────────────────────────────────────────────────────
    if not isinstance(raw_email, str) or not raw_email.strip():
        raise ValueError("raw_email must be a non-empty string.")

    # ── Run the three detection passes ────────────────────────────────────────
    # Each pass is independent — order does not matter.
    urgency     = _detect_urgency(raw_email)
    links       = _detect_suspicious_links(raw_email)
    credentials = _detect_credential_harvesting(raw_email)

    # ── Aggregate into a single risk score ────────────────────────────────────
    risk_score, risk_label = _calculate_risk(urgency, links, credentials)

    # ── Build the human-readable explanation ──────────────────────────────────
    reasoning = _build_reasoning(urgency, links, credentials, risk_score, risk_label)

    # ── Signals in the format the Gemini service expects ──────────────────────
    signals = []
    if urgency["count"]:
        signals.append({"pass": "urgency", "detail": f"Urgency phrases: {', '.join(urgency['matches'])}", "sub_score": urgency["sub_score"]})
    if links["flagged_count"]:
        signals.append({"pass": "suspicious_links", "detail": f"Flagged links: {', '.join(u['url'] for u in links['flagged_urls'])}", "sub_score": links["sub_score"]})
    if credentials["count"]:
        signals.append({"pass": "credential_harvest", "detail": f"Credential requests: {', '.join(credentials['matches'])}", "sub_score": credentials["sub_score"]})

    # ── Assemble and return the final report dict ─────────────────────────────
    return {
        "signals":            signals,
        "risk_score":         risk_score,
        "risk_label":         risk_label,
        "reasoning":          reasoning,
        "urgency":            urgency,
        "suspicious_links":   links,
        "credential_harvest": credentials,
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 9 — CLI entry point
# ─────────────────────────────────────────────────────────────────────────────
# Executes only when running `python email_agent.py` directly.
# When imported by another module (e.g. a dispatcher agent), this is skipped.

if __name__ == "__main__":

    # ── Test samples ──────────────────────────────────────────────────────────
    # Four samples covering the expected risk spectrum.

    samples = [
        # 1. High-risk phishing email — all three signals present.
        (
            "HIGH/CRITICAL — classic phishing",
            """\
From: security@paypa1-secure.xyz
To: victim@company.com
Subject: Urgent: Your PayPal account has been suspended

Dear Customer,

We detected unusual sign-in activity on your account.
Your account will be terminated within 24 hours unless you act now.

Please verify your identity immediately by clicking the link below:
http://paypa1-secure.xyz/login/verify?token=8f3a2b1c9d4e

Enter your username, password, and date of birth to restore access.
Failure to comply will result in permanent account closure.

Regards,
PayPal Security Team"""
        ),

        # 2. Medium-risk — urgency language but no harvest phrases or bad links.
        (
            "MEDIUM — urgency only",
            """\
From: hr@company.com
To: all-staff@company.com
Subject: Action Required: Benefits enrollment closes today

Hi team,

This is your last chance to update your benefits selection for 2026.
The portal closes tonight — act now to avoid losing your coverage.

Log in at https://benefits.company.com/enroll

Thanks,
HR Team"""
        ),

        # 3. Low-risk — normal transactional email.
        (
            "LOW — transactional",
            """\
From: orders@shop.com
To: customer@example.com
Subject: Your order has shipped

Hi Jane,

Your order #12345 has shipped and will arrive by Friday.
Track your package: https://shop.com/track/12345

Thanks for shopping with us.

— The Shop Team"""
        ),

        # 4. Critical — link + credential harvest, minimal urgency.
        (
            "CRITICAL — credential harvest + bad link",
            """\
Subject: Verify your Microsoft account

Please confirm your identity to continue using your account.
Click here to verify: http://203.0.113.44/microsoft/login

Enter your username, password, and credit card number to proceed.
We need to verify your billing information to keep your account active.
Please provide your social security number for identity confirmation."""
        ),
    ]

    # ── Run analysis and print results ────────────────────────────────────────

    for label, email_text in samples:
        print("=" * 65)
        print(f"Sample       : {label}")
        print()

        try:
            result = analyse_email(email_text)
        except ValueError as err:
            print(f"[ERROR] {err}")
            continue

        print(f"  risk_score  : {result['risk_score']:.2f}")
        print(f"  risk_label  : {result['risk_label'].upper()}")
        print(f"  reasoning   : {result['reasoning']}")
        print()
        print(f"  urgency     : {result['urgency']['count']} match(es), "
              f"sub_score={result['urgency']['sub_score']:.2f}")
        print(f"  links       : {result['suspicious_links']['flagged_count']} flagged, "
              f"sub_score={result['suspicious_links']['sub_score']:.2f}")
        print(f"  credentials : {result['credential_harvest']['count']} match(es), "
              f"sub_score={result['credential_harvest']['sub_score']:.2f}")
        print()

    print("=" * 65)
    print("Analysis complete.")