# log_agent.py
# Version 0 — AI Security Analyst Agent: Log Analyser
#
# PURPOSE:
#   Accepts a raw security log string (one entry or a multi-line block),
#   runs six offline detection passes, and returns:
#     - risk_score  : float 0.0–1.0   (overall threat level)
#     - risk_label  : "low" | "medium" | "high" | "critical"
#     - signals     : list[dict]       (every fired signal across all passes)
#     - reasoning   : str              (human-readable summary)
#
# DETECTION PASSES:
#   A. Brute Force           — repeated auth failures / password attempts
#   B. Port Scanning         — sequential port probes, nmap-like signatures
#   C. Privilege Escalation  — sudo/su abuse, admin role changes
#   D. SQL Injection         — SQL syntax fragments in request logs
#   E. Directory Traversal   — path traversal sequences and sensitive file names
#   F. Request Flood         — HTTP error bursts, anomalous request volume
#
# DESIGN PRINCIPLES:
#   - Pure Python stdlib — no third-party packages, no network calls.
#   - Every detection pass is a standalone private function so it can be
#     tested, swapped, or extended independently in future versions.
#   - All signals are collected into a flat list so the caller can iterate
#     them without knowing which pass produced each one.
#   - Scores are additive and clamped; escalation rules can push the final
#     score above the raw sum when dangerous pass combinations fire together.
# ─────────────────────────────────────────────────────────────────────────────


# ── Standard library only ─────────────────────────────────────────────────────

import re           # Pattern matching for all six detection passes.
from collections import Counter
# Counter is a dict subclass that counts hashable items.
# We use it to tally IPs, ports, and status codes from log lines without
# writing manual counting loops.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 — Detection dictionaries and compiled patterns
# ─────────────────────────────────────────────────────────────────────────────
# All regex patterns and threshold constants live here, separated from logic,
# so adding a new signature never requires touching a function body.
# Patterns are compiled once at module load — re.compile() is called here,
# not inside the detector functions — to avoid recompiling on every call.

# ── 1A: Brute force patterns ──────────────────────────────────────────────────
# These match the plain-text log messages emitted by sshd, PAM, and common
# web authentication systems when a login attempt fails.
BRUTE_FORCE_PATTERNS = [
    re.compile(r"failed\s+password",           re.IGNORECASE),
    re.compile(r"authentication\s+failure",    re.IGNORECASE),
    re.compile(r"invalid\s+user",              re.IGNORECASE),
    # "Invalid user <name> from <ip>" — sshd's message for unknown usernames.
    re.compile(r"failed\s+login",              re.IGNORECASE),
    re.compile(r"login\s+incorrect",           re.IGNORECASE),
    # PAM's generic failure string used by su, login, and many daemons.
    re.compile(r"too\s+many\s+authentication\s+failures", re.IGNORECASE),
    # sshd emits this after MaxAuthTries is exceeded — strong brute-force signal.
    re.compile(r"(bad|illegal)\s+password",    re.IGNORECASE),
    re.compile(r"auth\s*:\s*(error|fail)",     re.IGNORECASE),
    # "auth: error" / "auth: fail" — generic PAM and RADIUS log style.
    re.compile(r"maximum\s+authentication\s+attempts\s+exceeded", re.IGNORECASE),
]

# Minimum number of brute-force pattern matches in the log block before
# we consider it a genuine attack rather than a one-off mistyped password.
BRUTE_FORCE_HIT_THRESHOLD = 3

# ── 1B: Port scan patterns ────────────────────────────────────────────────────
# Port scanners leave distinctive traces: many short-lived connections, refused
# connections, and sometimes explicit nmap/masscan fingerprints in IDS logs.
PORT_SCAN_PATTERNS = [
    re.compile(r"nmap",                                       re.IGNORECASE),
    # Nmap's TCP options set a distinctive pattern; some IDS tools name it.
    re.compile(r"masscan",                                    re.IGNORECASE),
    re.compile(r"port\s+scan",                               re.IGNORECASE),
    re.compile(r"syn\s+scan",                                re.IGNORECASE),
    # SYN scan (half-open scan) is nmap's default stealth technique.
    re.compile(r"connection\s+refused",                      re.IGNORECASE),
    re.compile(r"(connect|connection)\s+attempt",            re.IGNORECASE),
    re.compile(r"portscan\s+detected",                       re.IGNORECASE),
    re.compile(r"probe\s+from",                              re.IGNORECASE),
    # Snort/Suricata rule description for outbound scanning.
    re.compile(r"stealth\s+scan",                            re.IGNORECASE),
    re.compile(r"xmas\s+scan|fin\s+scan|null\s+scan",        re.IGNORECASE),
    # Christmas-tree, FIN, and NULL scans — alternative TCP flag abuse techniques.
]

# We also extract port numbers from log lines to detect sequential port probing.
# The regex below extracts "port NNNN" or "dport=NNNN" from firewall log lines.
PORT_NUMBER_RE = re.compile(r"(?:d?port|dpt)[=:\s]+(\d{1,5})", re.IGNORECASE)

# Minimum number of distinct destination ports from the same log block
# before we treat it as a scan rather than normal service traffic.
PORT_SCAN_DISTINCT_THRESHOLD = 5

# ── 1C: Privilege escalation patterns ────────────────────────────────────────
# Attackers escalate privileges either by abusing sudo/su directly or by
# exploiting a vulnerability that grants elevated rights silently.
PRIVESC_PATTERNS = [
    re.compile(r"sudo[:\s]+.*FAILED",                        re.IGNORECASE),
    # sudo logs "FAILED" when the user enters the wrong password.
    re.compile(r"sudo[:\s]+.*authentication\s+failure",      re.IGNORECASE),
    re.compile(r"incorrect\s+password\s+attempt.*sudo",      re.IGNORECASE),
    re.compile(r"\bsu\b.*root",                              re.IGNORECASE),
    # "su root" or "su - root" — direct superuser switch.
    re.compile(r"su:\s*(bad|incorrect|failed)",              re.IGNORECASE),
    re.compile(r"(added|removed|modified)\s+(user|group)",   re.IGNORECASE),
    # Account management events — could indicate persistence after escalation.
    re.compile(r"usermod|groupmod|useradd|userdel",          re.IGNORECASE),
    # Direct calls to user management commands are suspicious in production logs.
    re.compile(r"(wheel|sudo|admin)\s+group",                re.IGNORECASE),
    # Adding a user to sudo/wheel/admin group is a classic persistence move.
    re.compile(r"privilege\s+escalat",                       re.IGNORECASE),
    # IDS/EDR tools may name this directly in their alert messages.
    re.compile(r"setuid|setgid|chmod\s+[0-9]*[s][0-9]",     re.IGNORECASE),
    # Setting the SUID/SGID bit on an executable grants it elevated runtime rights.
    re.compile(r"pam_unix.*session\s+opened\s+for\s+user\s+root", re.IGNORECASE),
    # PAM reports a root session opening — legitimate but always worth auditing.
]

# An escalation is more concerning when sudo FAILURES are followed by a
# sudo SUCCESS in the same log block (implying the attacker eventually guessed
# the password or switched technique).
PRIVESC_SUCCESS_RE = re.compile(
    r"sudo[:\s]+.*\bCOMMAND\b",
    re.IGNORECASE
    # sudo logs "COMMAND=/path/to/cmd" when a command successfully executes.
)
PRIVESC_FAILURE_RE = re.compile(
    r"sudo[:\s]+.*(FAILED|authentication\s+failure|incorrect\s+password)",
    re.IGNORECASE
)

# ── 1D: SQL injection patterns ────────────────────────────────────────────────
# Web access logs record the raw URL including the query string.
# SQL injection payloads frequently survive URL-encoding and appear in plaintext
# in Apache/Nginx/IIS logs when the attacker doesn't bother to encode them.
SQLI_PATTERNS = [
    re.compile(r"union\s+select",                            re.IGNORECASE),
    # UNION SELECT is the workhorse of extractive SQL injection.
    re.compile(r"or\s+['\"]?1['\"]?\s*=\s*['\"]?1",         re.IGNORECASE),
    # Classic OR 1=1 tautology — forces WHERE clause to always be true.
    re.compile(r"drop\s+table",                              re.IGNORECASE),
    # DROP TABLE — destructive injection payload.
    re.compile(r"information_schema",                        re.IGNORECASE),
    # Attackers query INFORMATION_SCHEMA to enumerate database tables and columns.
    re.compile(r"select\s+.+\s+from\s+",                    re.IGNORECASE),
    # Generic SELECT ... FROM — may be a false positive in CMS-generated URLs,
    # but is significant when combined with other SQLi signals.
    re.compile(r"insert\s+into\s+",                         re.IGNORECASE),
    re.compile(r"update\s+\w+\s+set\s+",                    re.IGNORECASE),
    re.compile(r"sleep\s*\(\s*\d+\s*\)",                    re.IGNORECASE),
    # SLEEP(N) — time-based blind injection to infer data via response delay.
    re.compile(r"benchmark\s*\(",                            re.IGNORECASE),
    # BENCHMARK() — MySQL-specific time-based blind injection alternative.
    re.compile(r"waitfor\s+delay",                          re.IGNORECASE),
    # WAITFOR DELAY — MSSQL time-based blind injection.
    re.compile(r"(--|#|/\*)\s*(or|and|union|select)",        re.IGNORECASE),
    # SQL comment tokens (-- # /*) immediately before keywords = injection bypass.
    re.compile(r"xp_cmdshell",                              re.IGNORECASE),
    # MSSQL extended stored procedure — executes OS commands from SQL context.
    re.compile(r"load_file\s*\(",                            re.IGNORECASE),
    # MySQL LOAD_FILE() reads server-side files — used for data exfiltration.
    re.compile(r"into\s+(outfile|dumpfile)",                 re.IGNORECASE),
    # MySQL INTO OUTFILE/DUMPFILE writes query results to disk — web shell risk.
]

# ── 1E: Directory traversal patterns ─────────────────────────────────────────
# Attackers attempt to read files outside the web root by inserting "../"
# sequences or directly naming sensitive system files in request paths.
TRAVERSAL_PATTERNS = [
    re.compile(r"\.\./",                                     re.IGNORECASE),
    # Basic Unix path traversal — "../../etc/passwd"
    re.compile(r"\.\.[/\\]",                                 re.IGNORECASE),
    # Covers both forward slash and backslash variants (Windows traversal too).
    re.compile(r"%2e%2e[%2f%5c]",                           re.IGNORECASE),
    # URL-encoded "../" — %2e = '.', %2f = '/', %5c = '\'.
    re.compile(r"%252e%252e",                                re.IGNORECASE),
    # Double-encoded ".." — used to bypass single-decode input filters.
    re.compile(r"/etc/passwd",                               re.IGNORECASE),
    # Direct request for the Unix password file — a definitive traversal attempt.
    re.compile(r"/etc/shadow",                               re.IGNORECASE),
    # Shadow password file — contains hashed passwords; highly sensitive.
    re.compile(r"windows[/\\]system32",                      re.IGNORECASE),
    # Windows System32 directory traversal target.
    re.compile(r"win\.ini|boot\.ini",                        re.IGNORECASE),
    # Classic Windows config file targets in traversal probes.
    re.compile(r"/proc/self/environ",                        re.IGNORECASE),
    # Linux procfs — leaks environment variables including secret keys.
    re.compile(r"(local|remote)\s+file\s+inclusion",         re.IGNORECASE),
    # IDS/WAF log entries naming LFI/RFI explicitly.
    re.compile(r"php://|file://|expect://",                  re.IGNORECASE),
    # PHP stream wrappers — used in PHP LFI attacks to read or execute files.
    re.compile(r"\.(htaccess|htpasswd)",                     re.IGNORECASE),
    # Apache config files that would expose auth credentials if disclosed.
]

# ── 1F: Request flood patterns ────────────────────────────────────────────────
# HTTP error codes in access logs indicate either attack probe patterns
# (many 404s from directory brute-force) or application abuse (many 500s
# suggesting fuzzing or repeated failed injections).
HTTP_STATUS_RE = re.compile(r'\s(4\d{2}|5\d{2})\s', re.IGNORECASE)
# Matches a 3-digit HTTP status code (4xx or 5xx) surrounded by spaces.
# The surrounding spaces reduce false matches against port numbers or IDs.

FLOOD_PATTERNS = [
    re.compile(r"(dos|ddos|denial.of.service)",              re.IGNORECASE),
    re.compile(r"rate\s+limit\s+(exceeded|reached)",         re.IGNORECASE),
    # Application-level rate limiting — the app itself detected too many requests.
    re.compile(r"too\s+many\s+requests",                     re.IGNORECASE),
    # HTTP 429 log message — standard rate-limit response.
    re.compile(r"(request|connection)\s+(flood|storm|burst)", re.IGNORECASE),
    re.compile(r"high\s+(traffic|load|request\s+rate)",      re.IGNORECASE),
    re.compile(r"bandwidth\s+(limit|exceeded)",              re.IGNORECASE),
    re.compile(r"syn\s+flood",                               re.IGNORECASE),
    # TCP SYN flood — a Layer 4 DoS technique; separate from SYN scanning above.
]

# Thresholds for HTTP error-based flood detection.
# If the log block contains more than these many error lines we fire the signal.
FLOOD_404_THRESHOLD = 10    # >10 Not Found errors → directory brute-force probe.
FLOOD_5XX_THRESHOLD = 8     # >8 server errors → fuzzing or injection flood.
FLOOD_TOTAL_THRESHOLD = 20  # >20 total 4xx/5xx lines → general request flood.

# ── 1G: Risk thresholds ───────────────────────────────────────────────────────
# Maps a minimum score to a human-readable label.
# Ordered from highest to lowest so the first match gives the correct band.
RISK_THRESHOLDS = [
    (0.75, "critical"),
    (0.50, "high"),
    (0.25, "medium"),
    (0.00, "low"),
]

# ── 1H: Escalation thresholds ─────────────────────────────────────────────────
# These constants enforce the escalation rules described in the spec.
# They override the raw additive score when dangerous signal combinations occur.
ESCALATION_MULTI_SIGNAL_MIN   = 0.80
# Any log block that fires 2+ distinct passes is inherently more dangerous than
# a single-pass block at the same raw score — this floor reflects that.

ESCALATION_PRIVESC_BRUTE_MIN  = 0.90
# A brute force attack that successfully escalates privileges is a near-complete
# account compromise — the 0.90 floor ensures it is always CRITICAL.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2 — Helper functions
# ─────────────────────────────────────────────────────────────────────────────

def _count_pattern_hits(patterns: list, text: str) -> tuple[int, list[str]]:
    """
    Runs every compiled pattern in `patterns` against `text`.
    Returns (hit_count, matched_strings).

    Parameters:
        patterns : list of compiled re.Pattern objects
        text     : the log string to search

    Returns:
        hit_count      : int — number of patterns that matched at least once
        matched_strings: list[str] — the actual text each pattern matched

    We count patterns, not individual occurrences, so a log with 100
    "Failed password" lines counts as 1 hit for that pattern (but the
    brute-force detector also counts raw line frequency separately).
    """

    hit_count = 0
    matched_strings = []

    for pattern in patterns:
        # re.search finds the FIRST match anywhere in the string.
        # We use search (not findall) here because we only want to know
        # *whether* each pattern fires, not how many times.
        match = pattern.search(text)
        if match:
            hit_count += 1
            matched_strings.append(match.group(0).strip())
            # .group(0) returns the entire matched substring.

    return hit_count, matched_strings


def _count_pattern_occurrences(pattern: re.Pattern, text: str) -> int:
    """
    Counts how many times `pattern` appears in `text` (all occurrences,
    not just the first).  Used for frequency-based thresholds.

    Parameters:
        pattern : a compiled re.Pattern
        text    : the log string to search

    Returns:
        int — total number of non-overlapping matches found
    """
    # re.findall returns a list of all matches; len() gives the count.
    return len(pattern.findall(text))


def _extract_ips(text: str) -> list[str]:
    """
    Extracts all IPv4 addresses that appear in `text`.

    Used by the brute-force detector to check whether failures are
    concentrated from a single source IP (higher confidence of attack).

    Returns a list of IP strings (may contain duplicates — intentional,
    because we later use Counter to tally per-IP frequency).
    """

    ip_pattern = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
    # \b word-boundary anchors prevent matching partial IPs inside longer numbers.
    return ip_pattern.findall(text)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — Detection pass A: Brute force
# ─────────────────────────────────────────────────────────────────────────────

def _detect_brute_force(text: str) -> dict | None:
    """
    Detects brute-force authentication attacks in log text.

    Three complementary sub-checks:
      1. Pattern hit count  — how many distinct failure-message patterns match.
      2. Line frequency     — how many total "Failed password" lines appear
                              (repeated lines = repeated attempts).
      3. IP concentration   — whether failures cluster around a single source IP
                              (random scatter suggests noise; concentration = attack).

    A signal fires if:
      - At least BRUTE_FORCE_HIT_THRESHOLD distinct patterns match, OR
      - A single pattern matches many times (raw_line_count >= threshold), OR
      - More than 5 failures originate from one IP.

    Sub-score: 0.55

    Returns a signal dict or None.
    """

    hit_count, matched = _count_pattern_hits(BRUTE_FORCE_PATTERNS, text)

    # Count total occurrences of the most common failure string separately.
    # This catches a log that has 50x "Failed password" but only 1 pattern hit.
    raw_failed_lines = _count_pattern_occurrences(
        re.compile(r"failed\s+password", re.IGNORECASE), text
    )
    raw_auth_failures = _count_pattern_occurrences(
        re.compile(r"authentication\s+failure", re.IGNORECASE), text
    )
    # We take whichever count is higher as the representative failure volume.
    total_failures = max(raw_failed_lines, raw_auth_failures, hit_count)

    # ── IP concentration check ────────────────────────────────────────────────
    ips = _extract_ips(text)
    ip_counts = Counter(ips)
    # Counter(["1.2.3.4", "1.2.3.4", "5.6.7.8"]) → {"1.2.3.4": 2, "5.6.7.8": 1}
    most_common_ip, most_common_count = (
        ip_counts.most_common(1)[0] if ip_counts else ("", 0)
    )
    # .most_common(1) returns a list with one (ip, count) tuple; we unpack it.
    # If no IPs found, default to empty string and zero count.

    ip_concentrated = (
    most_common_count >= 5
    and total_failures >= BRUTE_FORCE_HIT_THRESHOLD)
    # 5+ failures from one IP is a strong brute-force indicator.

    # ── Decision ─────────────────────────────────────────────────────────────
    fires = (
        hit_count >= BRUTE_FORCE_HIT_THRESHOLD
        or total_failures >= BRUTE_FORCE_HIT_THRESHOLD
        or ip_concentrated
    )

    if not fires:
        return None

    # Build a human-readable detail string capturing the key evidence.
    detail_parts = []
    if hit_count >= BRUTE_FORCE_HIT_THRESHOLD:
        detail_parts.append(f"{hit_count} distinct failure pattern(s) matched")
    if total_failures >= BRUTE_FORCE_HIT_THRESHOLD:
        detail_parts.append(f"{total_failures} total failure line(s) detected")
    if ip_concentrated:
        detail_parts.append(
            f"{most_common_count} failures from single IP {most_common_ip}"
        )

    return {
        "pass":      "brute_force",
        "detail":    f"Brute-force indicators: {'; '.join(detail_parts)}.",
        "sub_score": 0.55,
        # Store supporting evidence for the escalation check in Section 9.
        "_meta": {
            "hit_count":    hit_count,
            "total_failures": total_failures,
            "top_ip":       most_common_ip,
            "top_ip_count": most_common_count,
            "matches":      matched[:5],   # Cap at 5 samples for readability.
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — Detection pass B: Port scanning
# ─────────────────────────────────────────────────────────────────────────────

def _detect_port_scan(text: str) -> dict | None:
    """
    Detects port scanning activity in log text.

    Two complementary sub-checks:
      1. Pattern matching  — known scanner names and IDS alert strings.
      2. Port diversity    — distinct destination ports found in the log block.
                            Five or more distinct ports from one log block
                            suggests a scanner probing the host.

    Sub-score: 0.45

    Returns a signal dict or None.
    """

    hit_count, matched = _count_pattern_hits(PORT_SCAN_PATTERNS, text)

    # Extract all port numbers mentioned in the log block.
    all_ports = PORT_NUMBER_RE.findall(text)
    # findall with a capture group returns the captured substrings (port digits).
    distinct_ports = set(all_ports)
    # A set automatically de-duplicates — we care about *variety* not frequency.
    port_diversity = len(distinct_ports)

    port_sweep = port_diversity >= PORT_SCAN_DISTINCT_THRESHOLD
    # 5+ distinct destination ports in one log block = likely scan.

    if hit_count == 0 and not port_sweep:
        return None

    detail_parts = []
    if hit_count > 0:
        detail_parts.append(f"{hit_count} scanner pattern(s) matched")
    if port_sweep:
        detail_parts.append(
            f"{port_diversity} distinct destination port(s) probed"
        )

    return {
        "pass":      "port_scan",
        "detail":    f"Port scan indicators: {'; '.join(detail_parts)}.",
        "sub_score": 0.45,
        "_meta": {
            "hit_count":     hit_count,
            "port_diversity": port_diversity,
            "matches":       matched[:5],
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — Detection pass C: Privilege escalation
# ─────────────────────────────────────────────────────────────────────────────

def _detect_privilege_escalation(text: str) -> dict | None:
    """
    Detects privilege escalation attempts in log text.

    Two layers:
      1. General pattern matching — sudo/su failures, account modifications,
         SUID manipulation, PAM root sessions.
      2. Failure-then-success sequence — if sudo FAILURE and sudo COMMAND
         (success) both appear in the same block, the attacker likely
         succeeded after repeated attempts.  This is noted in _meta for the
         escalation rule in _calculate_risk().

    Sub-score: 0.60 — the highest base sub_score because privilege escalation
    directly enables persistence and lateral movement.

    Returns a signal dict or None.
    """

    hit_count, matched = _count_pattern_hits(PRIVESC_PATTERNS, text)

    if hit_count == 0:
        return None

    # Check for the dangerous failure-then-success sequence.
    has_failure = bool(PRIVESC_FAILURE_RE.search(text))
    has_success = bool(PRIVESC_SUCCESS_RE.search(text))
    failure_then_success = has_failure and has_success
    # If both appear, the attacker failed initially but later ran a command
    # with elevated rights — this warrants the brute+privesc escalation rule.

    detail_parts = [f"{hit_count} escalation pattern(s) matched"]
    if failure_then_success:
        detail_parts.append(
            "sudo failure(s) followed by successful command execution detected"
        )

    return {
        "pass":      "privilege_escalation",
        "detail":    f"Privilege escalation indicators: {'; '.join(detail_parts)}.",
        "sub_score": 0.60,
        "_meta": {
            "hit_count":           hit_count,
            "failure_then_success": failure_then_success,
            "matches":             matched[:5],
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 — Detection pass D: SQL injection
# ─────────────────────────────────────────────────────────────────────────────

def _detect_sqli(text: str) -> dict | None:
    """
    Detects SQL injection payloads in log text (typically web access logs).

    Pattern matching only — SQL fragments in URLs are unambiguous injection
    signals because no legitimate URL path contains UNION SELECT or OR 1=1.

    Sub-score: 0.55

    Returns a signal dict or None.
    """

    hit_count, matched = _count_pattern_hits(SQLI_PATTERNS, text)

    if hit_count == 0:
        return None

    return {
        "pass":      "sql_injection",
        "detail":    (
            f"SQL injection indicators: {hit_count} pattern(s) matched "
            f"({', '.join(repr(m) for m in matched[:3])})."
            # repr() wraps each match in quotes so the output is unambiguous.
        ),
        "sub_score": 0.55,
        "_meta": {
            "hit_count": hit_count,
            "matches":   matched[:5],
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 7 — Detection pass E: Directory traversal
# ─────────────────────────────────────────────────────────────────────────────

def _detect_traversal(text: str) -> dict | None:
    """
    Detects directory traversal and local/remote file inclusion attempts.

    Matches both raw path traversal sequences ("../") and URL-encoded
    variants ("%2e%2e/"), plus direct references to sensitive system files.

    Sub-score: 0.50

    Returns a signal dict or None.
    """

    hit_count, matched = _count_pattern_hits(TRAVERSAL_PATTERNS, text)

    if hit_count == 0:
        return None

    return {
        "pass":      "directory_traversal",
        "detail":    (
            f"Directory traversal indicators: {hit_count} pattern(s) matched "
            f"({', '.join(repr(m) for m in matched[:3])})."
        ),
        "sub_score": 0.50,
        "_meta": {
            "hit_count": hit_count,
            "matches":   matched[:5],
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 8 — Detection pass F: Request flood / anomaly
# ─────────────────────────────────────────────────────────────────────────────

def _detect_request_flood(text: str) -> dict | None:
    """
    Detects request flood and traffic anomaly patterns in log text.

    Two complementary sub-checks:
      1. Keyword matching — explicit DoS/flood/rate-limit terms in logs.
      2. HTTP error volume — counts 4xx and 5xx status codes in the block.
         High error counts indicate directory brute-force (404s) or
         repeated failed injection/fuzzing attempts (500s).

    Sub-score: 0.40 — lowest base sub_score because error spikes can have
    legitimate causes (misconfigured clients, crawler noise).

    Returns a signal dict or None.
    """

    hit_count, matched = _count_pattern_hits(FLOOD_PATTERNS, text)

    # Extract all HTTP status codes from the log block.
    all_statuses = HTTP_STATUS_RE.findall(text)
    # findall returns a list of the captured group strings, e.g. ["404", "404", "500"].
    status_counts = Counter(all_statuses)
    # Counter tallies frequency: {"404": 14, "500": 3, ...}

    # Sum all 4xx codes.
    count_4xx = sum(v for k, v in status_counts.items() if k.startswith("4"))
    # Sum all 5xx codes.
    count_5xx = sum(v for k, v in status_counts.items() if k.startswith("5"))
    total_errors = count_4xx + count_5xx

    # Determine which thresholds were crossed.
    flood_404   = count_4xx  >= FLOOD_404_THRESHOLD
    flood_5xx   = count_5xx  >= FLOOD_5XX_THRESHOLD
    flood_total = total_errors >= FLOOD_TOTAL_THRESHOLD

    fires = hit_count > 0 or flood_404 or flood_5xx or flood_total

    if not fires:
        return None

    detail_parts = []
    if hit_count > 0:
        detail_parts.append(f"{hit_count} flood/DoS pattern(s) matched")
    if flood_404:
        detail_parts.append(f"{count_4xx} HTTP 4xx error(s) detected")
    if flood_5xx:
        detail_parts.append(f"{count_5xx} HTTP 5xx error(s) detected")
    if flood_total and not (flood_404 or flood_5xx):
        # Only mention total if neither individual threshold fired,
        # to avoid repeating the same information three times.
        detail_parts.append(f"{total_errors} total HTTP error(s) detected")

    return {
        "pass":      "request_flood",
        "detail":    f"Request flood indicators: {'; '.join(detail_parts)}.",
        "sub_score": 0.40,
        "_meta": {
            "hit_count":    hit_count,
            "count_4xx":    count_4xx,
            "count_5xx":    count_5xx,
            "total_errors": total_errors,
            "matches":      matched[:5],
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 9 — Risk aggregation
# ─────────────────────────────────────────────────────────────────────────────

def _calculate_risk(signals: list[dict]) -> tuple[float, str]:
    """
    Converts the list of fired signals into a final (risk_score, risk_label).

    Step 1 — Additive base score:
        raw = sum of all signal sub_scores, clamped to [0.0, 1.0].

    Step 2 — Escalation rules (applied after the base score):
        Rule 1: If 2 or more signals fire, score >= ESCALATION_MULTI_SIGNAL_MIN (0.80).
        Rule 2: If both brute_force AND privilege_escalation fire,
                score >= ESCALATION_PRIVESC_BRUTE_MIN (0.90).
        Rules are applied with max() so the score can only go up, never down.

    Step 3 — Label assignment:
        First RISK_THRESHOLD the score meets or exceeds.

    Parameters:
        signals — list of signal dicts (output of the six detector functions).

    Returns:
        (risk_score: float, risk_label: str)
    """

    # ── Step 1: Additive base score ───────────────────────────────────────────
    raw = sum(s["sub_score"] for s in signals)
    # Generator expression: iterate signals, extract "sub_score", sum them all.
    risk_score = round(max(0.0, min(1.0, raw)), 2)
    # Clamp to [0.0, 1.0] and round to 2 decimal places.

    # ── Step 2: Escalation rules ──────────────────────────────────────────────

    # Collect the names of passes that fired.
    fired_passes = {s["pass"] for s in signals}
    # Set comprehension — gives us a set like {"brute_force", "privilege_escalation"}.

    # Rule 1: Multi-signal escalation.
    if len(fired_passes) >= 2:
        # Two or more independent attack techniques in the same log block
        # indicate a compound or multi-stage attack.
        risk_score = max(risk_score, ESCALATION_MULTI_SIGNAL_MIN)
        # max() ensures we only increase the score, never decrease it.

    # Rule 2: Brute force + privilege escalation compound escalation.
    if "brute_force" in fired_passes and "privilege_escalation" in fired_passes:
        # The attacker brute-forced credentials AND escalated — this is the
        # textbook account-compromise kill chain.
        risk_score = max(risk_score, ESCALATION_PRIVESC_BRUTE_MIN)

    risk_score = round(risk_score, 2)
    # Re-round after possible escalation adjustments.

    # ── Step 3: Label assignment ──────────────────────────────────────────────
    risk_label = "low"   # Fallback; overwritten on first threshold match.
    for threshold, label in RISK_THRESHOLDS:
        if risk_score >= threshold:
            risk_label = label
            break   # Stop at the highest matching band.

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
    Constructs a plain-English summary from all fired signals.

    One sentence per signal, drawn from each signal's "detail" field.
    Ends with the verdict sentence regardless of signal count.

    Parameters:
        signals    — list of fired signal dicts
        risk_score — final clamped score from _calculate_risk()
        risk_label — human-readable label from _calculate_risk()

    Returns:
        str — a single paragraph joining all sentences with spaces.
    """

    parts = []

    for signal in signals:
        # Each signal carries a pre-written "detail" description from its
        # detector function — we just collect and concatenate them here.
        parts.append(signal["detail"])

    if not parts:
        # No pass fired — the log block looks clean.
        parts.append("No threat signals detected in the log data.")

    # The verdict sentence always appears last, regardless of signal count.
    parts.append(
        f"Overall risk score: {risk_score:.2f} — classified as {risk_label.upper()}."
    )

    return " ".join(parts)
    # " ".join() concatenates all sentences into one paragraph separated by spaces.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 11 — Public interface
# ─────────────────────────────────────────────────────────────────────────────

def analyse_log(raw_log: str) -> dict:
    """
    Main entry point.  Accepts a raw log string and returns a full
    threat-analysis report.

    Parameters:
        raw_log : str — one or more log lines as a single string.
                        Headers, timestamps, and multi-line blocks are all fine.

    Returns:
        {
            "risk_score":  float,       # 0.00–1.00
            "risk_label":  str,         # "low" | "medium" | "high" | "critical"
            "signals":     list[dict],  # every fired signal across all passes
            "reasoning":   str          # human-readable summary
        }

    Each entry in "signals" looks like:
        {
            "pass":      str,    # which detection pass produced this signal
            "detail":    str,    # human-readable description
            "sub_score": float,  # this signal's individual contribution
            "_meta":     dict    # supporting evidence (counts, matched strings)
        }

    Note: "_meta" is intentionally included in the return value so upstream
    agents (e.g. a dispatcher) can make routing decisions based on raw counts
    without re-parsing the log.

    Raises:
        ValueError — if raw_log is not a non-empty string.
    """

    # ── Input validation ──────────────────────────────────────────────────────
    if not isinstance(raw_log, str) or not raw_log.strip():
        raise ValueError("raw_log must be a non-empty string.")

    # ── Run the six detection passes ──────────────────────────────────────────
    # Each function returns a signal dict or None.
    # We collect raw results first, then filter.
    raw_signals = [
        _detect_brute_force(raw_log),           # Pass A
        _detect_port_scan(raw_log),             # Pass B
        _detect_privilege_escalation(raw_log),  # Pass C
        _detect_sqli(raw_log),                  # Pass D
        _detect_traversal(raw_log),             # Pass E
        _detect_request_flood(raw_log),         # Pass F
    ]

    # Filter out None values — only fired signals remain.
    signals = [s for s in raw_signals if s is not None]
    # List comprehension: `if s is not None` keeps only non-None dicts.

    # ── Aggregate into a single risk score + label ────────────────────────────
    risk_score, risk_label = _calculate_risk(signals)

    # ── Build the human-readable explanation ──────────────────────────────────
    reasoning = _build_reasoning(signals, risk_score, risk_label)

    # ── Assemble and return the report ────────────────────────────────────────
    return {
        "risk_score": risk_score,
        "risk_label": risk_label,
        "signals":    signals,
        "reasoning":  reasoning,
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 12 — CLI / testing entry point
# ─────────────────────────────────────────────────────────────────────────────
# Executes only when running `python log_agent.py` directly.
# When imported by another module (e.g. router_agent or a dispatcher),
# Python sets __name__ to the module name, not "__main__", so this is skipped.

if __name__ == "__main__":

    # ── Test samples ──────────────────────────────────────────────────────────
    # Eight realistic log blocks — one per detection pass, plus a multi-stage
    # compound attack and a benign log that should score LOW.

    samples = [

        # ── Sample 1: Brute force (Pass A) ────────────────────────────────────
        (
            "HIGH — SSH brute force from single IP",
            """\
Jun 10 03:21:01 webserver sshd[4821]: Failed password for root from 198.51.100.7 port 54301 ssh2
Jun 10 03:21:03 webserver sshd[4821]: Failed password for root from 198.51.100.7 port 54302 ssh2
Jun 10 03:21:05 webserver sshd[4821]: Failed password for invalid user admin from 198.51.100.7 port 54303 ssh2
Jun 10 03:21:07 webserver sshd[4821]: Failed password for root from 198.51.100.7 port 54304 ssh2
Jun 10 03:21:09 webserver sshd[4821]: Failed password for root from 198.51.100.7 port 54305 ssh2
Jun 10 03:21:11 webserver sshd[4821]: Failed password for root from 198.51.100.7 port 54306 ssh2
Jun 10 03:21:13 webserver sshd[4821]: error: maximum authentication attempts exceeded for root from 198.51.100.7"""
        ),

        # ── Sample 2: Port scan (Pass B) ──────────────────────────────────────
        (
            "MEDIUM — Nmap port scan detected by firewall",
            """\
Jun 10 14:00:01 fw01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.5 DST=10.0.0.1 PROTO=TCP DPT=22 SYN
Jun 10 14:00:01 fw01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.5 DST=10.0.0.1 PROTO=TCP DPT=23 SYN
Jun 10 14:00:01 fw01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.5 DST=10.0.0.1 PROTO=TCP DPT=25 SYN
Jun 10 14:00:01 fw01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.5 DST=10.0.0.1 PROTO=TCP DPT=80 SYN
Jun 10 14:00:01 fw01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.5 DST=10.0.0.1 PROTO=TCP DPT=443 SYN
Jun 10 14:00:01 fw01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.5 DST=10.0.0.1 PROTO=TCP DPT=3306 SYN
Jun 10 14:00:02 fw01 snort[1337]: [1:469:1] SCAN nmap TCP from 203.0.113.5 port scan detected"""
        ),

        # ── Sample 3: Privilege escalation (Pass C) ───────────────────────────
        (
            "HIGH — sudo abuse with failure then success",
            """\
Jun 10 09:15:00 appserver sudo: jdoe : authentication failure ; TTY=pts/1 ; PWD=/home/jdoe ; USER=root ; COMMAND=/bin/bash
Jun 10 09:15:03 appserver sudo: jdoe : authentication failure ; TTY=pts/1 ; PWD=/home/jdoe ; USER=root ; COMMAND=/bin/bash
Jun 10 09:15:07 appserver sudo: jdoe : TTY=pts/1 ; PWD=/home/jdoe ; USER=root ; COMMAND=/bin/bash
Jun 10 09:15:08 appserver sudo: pam_unix(sudo:session): session opened for user root by jdoe(uid=0)
Jun 10 09:15:09 appserver usermod[9341]: add 'jdoe' to group 'sudo'"""
        ),

        # ── Sample 4: SQL injection (Pass D) ──────────────────────────────────
        (
            "HIGH — SQL injection in web access log",
            """\
10.0.0.5 - - [10/Jun/2026:11:22:33 +0000] "GET /search?q=shoes HTTP/1.1" 200 4521
10.0.0.5 - - [10/Jun/2026:11:22:35 +0000] "GET /product?id=1 UNION SELECT username,password FROM users-- HTTP/1.1" 500 312
10.0.0.5 - - [10/Jun/2026:11:22:36 +0000] "GET /product?id=1 OR 1=1-- HTTP/1.1" 200 8833
10.0.0.5 - - [10/Jun/2026:11:22:37 +0000] "GET /product?id=1; DROP TABLE orders-- HTTP/1.1" 500 312
10.0.0.5 - - [10/Jun/2026:11:22:38 +0000] "GET /product?id=1 AND SLEEP(5)-- HTTP/1.1" 200 8833
10.0.0.5 - - [10/Jun/2026:11:22:40 +0000] "GET /admin?table=INFORMATION_SCHEMA.TABLES HTTP/1.1" 403 154"""
        ),

        # ── Sample 5: Directory traversal (Pass E) ────────────────────────────
        (
            "HIGH — directory traversal and LFI attempts",
            """\
192.168.1.101 - - [10/Jun/2026:13:05:01 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 200 1503
192.168.1.101 - - [10/Jun/2026:13:05:02 +0000] "GET /download?file=..%2F..%2F..%2Fetc%2Fshadow HTTP/1.1" 403 289
192.168.1.101 - - [10/Jun/2026:13:05:03 +0000] "GET /view?page=php://filter/convert.base64-encode/resource=config.php HTTP/1.1" 200 4096
192.168.1.101 - - [10/Jun/2026:13:05:04 +0000] "GET /view?page=....//....//....//windows/system32/drivers/etc/hosts HTTP/1.1" 404 289
192.168.1.101 - - [10/Jun/2026:13:05:05 +0000] "GET /.htaccess HTTP/1.1" 403 289"""
        ),

        # ── Sample 6: Request flood (Pass F) ──────────────────────────────────
        (
            "HIGH — HTTP 404 flood (directory brute-force)",
            """\
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /admin HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /wp-admin HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /phpmyadmin HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /admin.php HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /login.php HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /dashboard HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /config.php HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:01 +0000] "GET /setup.php HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:02 +0000] "GET /install.php HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:02 +0000] "GET /backup.php HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:02 +0000] "GET /old HTTP/1.1" 404 289
10.20.30.40 - - [10/Jun/2026:15:00:02 +0000] "GET /test.php HTTP/1.1" 404 289"""
        ),

        # ── Sample 7: Multi-stage attack (CRITICAL — all escalation rules) ────
        (
            "CRITICAL — multi-stage: brute force + privilege escalation + SQLi",
            """\
Jun 10 02:00:01 prod-db sshd[8812]: Failed password for www-data from 185.220.101.42 port 60001 ssh2
Jun 10 02:00:03 prod-db sshd[8812]: Failed password for www-data from 185.220.101.42 port 60002 ssh2
Jun 10 02:00:05 prod-db sshd[8812]: Failed password for www-data from 185.220.101.42 port 60003 ssh2
Jun 10 02:00:07 prod-db sshd[8812]: Failed password for www-data from 185.220.101.42 port 60004 ssh2
Jun 10 02:00:09 prod-db sshd[8812]: Accepted password for www-data from 185.220.101.42 port 60005 ssh2
Jun 10 02:00:15 prod-db sudo: www-data : authentication failure ; TTY=pts/0 ; USER=root ; COMMAND=/bin/bash
Jun 10 02:00:20 prod-db sudo: www-data : TTY=pts/0 ; PWD=/var/www ; USER=root ; COMMAND=/bin/bash
Jun 10 02:00:21 prod-db sudo: pam_unix(sudo:session): session opened for user root by www-data(uid=0)
Jun 10 02:00:25 prod-db apache2: 185.220.101.42 - - "GET /api/users?id=1 UNION SELECT table_name FROM information_schema.tables-- HTTP/1.1" 500 512
Jun 10 02:00:26 prod-db apache2: 185.220.101.42 - - "GET /api/users?id=1 OR 1=1-- HTTP/1.1" 200 15220"""
        ),

        # ── Sample 8: Benign log (LOW — should score 0.00) ────────────────────
        (
            "LOW — normal application log",
            """\
2026-06-10T08:00:01Z INFO  [app] Server started on port 8080
2026-06-10T08:00:05Z INFO  [app] Database connection pool initialised (10 connections)
2026-06-10T08:01:12Z INFO  [app] User 'alice' logged in successfully from 10.0.1.5
2026-06-10T08:01:45Z INFO  [app] Background job 'cleanup_sessions' completed in 120ms
2026-06-10T08:05:01Z INFO  [app] Scheduled backup started
2026-06-10T08:05:45Z INFO  [app] Scheduled backup completed: 2.3 GB written to s3://backups/
2026-06-10T08:10:00Z INFO  [app] Health check: OK (latency=4ms, db=OK, cache=OK)"""
        ),
    ]

    # ── Run analysis and print results ────────────────────────────────────────

    for label, log_text in samples:
        print("=" * 65)
        print(f"Sample     : {label}")
        print()

        try:
            result = analyse_log(log_text)
        except ValueError as err:
            print(f"[ERROR] {err}")
            continue
        # `continue` skips to the next sample if this one raised ValueError.

        print(f"  risk_score : {result['risk_score']:.2f}")
        print(f"  risk_label : {result['risk_label'].upper()}")
        print(f"  reasoning  : {result['reasoning']}")
        print()

        if result["signals"]:
            print("  signals fired:")
            for sig in result["signals"]:
                print(
                    f"    [{sig['pass']}]  "
                    f"sub_score={sig['sub_score']:.2f}  — "
                    f"{sig['detail']}"
                )
        else:
            print("  signals fired: none")
        print()

    print("=" * 65)
    print("Analysis complete.")