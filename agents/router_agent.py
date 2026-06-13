# router_agent.py
# Version 0 — AI Security Analyst Agent: Input Router
#
# PURPOSE:
#   Accepts a raw text input (email, URL, or log line/block),
#   calls the Claude API to classify it, and returns:
#     - input_type  : "email" | "url" | "log" | "unknown"
#     - confidence  : float between 0.0 and 1.0
#     - reasoning   : short explanation from the model
# ─────────────────────────────────────────────────────────────────────────────

# ── Standard library ──────────────────────────────────────────────────────────

import json        # Used to parse the structured JSON response from Claude.
import re          # Used for lightweight pre-checks before hitting the API.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — Lightweight pre-classifier (heuristics)
# ─────────────────────────────────────────────────────────────────────────────
# Before spending an API call, we run cheap regex heuristics.
# If a heuristic fires with high certainty we still call the API —
# the heuristics only set an *initial hint* logged for debugging.
# In v1 you could short-circuit here to save cost.

def _heuristic_hint(text: str) -> str:
    """
    Returns a rough string hint: 'email', 'url', 'log', or 'unclear'.
    This is never returned to the caller; it exists for developer insight.
    """

    # Strip the text so leading/trailing whitespace doesn't affect matching.
    t = text.strip()

    # ── URL check ──
    # A URL typically starts with a scheme (http/https/ftp) or www.
    # re.IGNORECASE makes the match case-insensitive.
    if re.match(r"^(https?://|ftp://|www\.)\S+", t, re.IGNORECASE):
        return "url"

    # ── Email check ──
    # Classic email headers start with "From:", "To:", "Subject:", or
    # "Received:". We look for any of these near the top of the text.
    # re.MULTILINE lets ^ match at the start of any line, not just the string.
    if re.search(r"^(From|To|Subject|Received|Date):", t, re.MULTILINE | re.IGNORECASE):
        return "email"

    # ── Log check ──
    # Common log patterns:
    #   ISO timestamp  : 2024-01-15T12:34:56
    #   syslog stamp   : Jan 15 12:34:56
    #   log level tags : [ERROR] / [WARN] / INFO / CRITICAL
    #   Apache/Nginx   : IP - - [dd/Mon/yyyy:HH:MM:SS]
    log_patterns = [
        r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}",   # ISO-ish timestamp
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d+\s+\d{2}:\d{2}:\d{2}\b",
        r"\b(ERROR|WARN(?:ING)?|INFO|DEBUG|CRITICAL|FATAL)\b",
        r"\d{1,3}(?:\.\d{1,3}){3}.+\[.+\]\s+\"[A-Z]+ ",  # Apache access log
    ]
    for pattern in log_patterns:
        if re.search(pattern, t, re.IGNORECASE):
            return "log"

    # None of the above matched clearly.
    return "unclear"

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — Core routing function
# ─────────────────────────────────────────────────────────────────────────────

def route_input(raw_input: str) -> dict:
    """
    Classifies `raw_input` using regex and rule-based logic only.
    No API calls. No network. Fully offline.

    Returns:
        {
            "input_type":  str,   # "email" | "url" | "log" | "unknown"
            "confidence":  float, # 0.0 – 1.0
            "reasoning":   str    # one-sentence explanation
        }

    Raises:
        ValueError — if `raw_input` is empty or not a string.
    """

    # ── Input validation ──────────────────────────────────────────────────────

    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("raw_input must be a non-empty string.")

    # Normalise once: strip outer whitespace, work on a clean copy.
    t = raw_input.strip()

    # ── Scoring engine ────────────────────────────────────────────────────────
    # Each type accumulates a score (0.0–1.0) based on how many of its
    # characteristic patterns are present.  The type with the highest score
    # wins.  If no type clears the minimum threshold (0.45) we return "unknown".

    scores = {"email": 0.0, "url": 0.0, "log": 0.0}

    # ── EMAIL rules ───────────────────────────────────────────────────────────

    # Standard RFC-2822 headers are the strongest email signal.
    # Each header found adds 0.25 (four headers → 1.0, capped later).
    email_headers = ["From:", "To:", "Subject:", "Date:", "Received:", "MIME-Version:", "Content-Type:"]
    header_hits = sum(
        1 for h in email_headers
        if re.search(rf"^{h}", t, re.MULTILINE | re.IGNORECASE)
    )
    # re.MULTILINE lets ^ match at the start of any line, not just the string start.
    scores["email"] += min(header_hits * 0.25, 0.75)
    # Cap header contribution at 0.75 so body signals can still push it to 1.0.

    # An @-address anywhere in the text is a soft supporting signal.
    if re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", t):
        scores["email"] += 0.20

    # A blank line separating headers from body is the classic email structure.
    if re.search(r"\n\n", t):
        scores["email"] += 0.05

    # ── URL rules ─────────────────────────────────────────────────────────────

    # A scheme at the very start of the (stripped) text is a strong URL signal.
    if re.match(r"^(https?://|ftp://)", t, re.IGNORECASE):
        scores["url"] += 0.60

    # www. prefix without a scheme is almost always a URL.
    if re.match(r"^www\.", t, re.IGNORECASE):
        scores["url"] += 0.50

    # Count all URLs anywhere in the text.
    url_matches = re.findall(r"https?://\S+|ftp://\S+|www\.\S+", t, re.IGNORECASE)
    # If the whole input is just one or two URLs (and nothing else), boost further.
    non_url_text = re.sub(r"https?://\S+|ftp://\S+|www\.\S+", "", t, flags=re.IGNORECASE).strip()
    if url_matches and len(non_url_text) < 30:
        # Very little text outside the URL(s) → almost certainly a URL input.
        scores["url"] += 0.35

    # A domain pattern even without a scheme (e.g. evil.ru/path) adds a weak signal.
    if re.search(r"\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/\S+", t):
        scores["url"] += 0.10

    # ── LOG rules ─────────────────────────────────────────────────────────────

    # ISO 8601 / syslog timestamps are the single strongest log indicator.
    if re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", t):
        scores["log"] += 0.55
    # Syslog-style: "Jun 10 14:32:01"
    if re.search(
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b",
        t, re.IGNORECASE
    ):
        scores["log"] += 0.45

    # Explicit log-level keywords boost the log score strongly.
    if re.search(r"\b(ERROR|WARN(?:ING)?|INFO|DEBUG|CRITICAL|FATAL|NOTICE)\b", t, re.IGNORECASE):
        scores["log"] += 0.25

    # Process/PID pattern common in syslog: "sshd[2391]:" or "kernel:"
    if re.search(r"\b\w+\[\d+\]:", t):
        scores["log"] += 0.20

    # Apache / Nginx access log: IP - - [timestamp] "METHOD /path HTTP/x.x" status
    if re.search(
        r'\d{1,3}(?:\.\d{1,3}){3}\s+-\s+-\s+\[.+?\]\s+"[A-Z]+ .+?"',
        t
    ):
        scores["log"] += 0.50

    # Multiple lines that each start with a timestamp → repeated log entries.
    timestamped_lines = re.findall(r"^\d{4}-\d{2}-\d{2}", t, re.MULTILINE)
    if len(timestamped_lines) >= 2:
        scores["log"] += 0.20
    # re.MULTILINE makes ^ match the start of each line.

    # ── Decision ──────────────────────────────────────────────────────────────

    # Clamp all scores to 1.0 so no category exceeds the maximum.
    for k in scores:
        scores[k] = min(scores[k], 1.0)

    # Find the winning type and its score.
    best_type = max(scores, key=lambda k: scores[k])
    best_score = scores[best_type]

    # Minimum confidence threshold — below this we say "unknown".
    THRESHOLD = 0.45

    if best_score < THRESHOLD:
        return {
            "input_type": "unknown",
            "confidence": round(best_score, 2),
            "reasoning": (
                f"No pattern group crossed the confidence threshold "
                f"(scores: email={scores['email']:.2f}, "
                f"url={scores['url']:.2f}, log={scores['log']:.2f})."
            )
        }

    # Build a human-readable reasoning string that names the signals that fired.
    reasoning_map = {
        "email": f"Matched {header_hits} RFC-2822 header(s) and/or an @-address pattern.",
        "url":   f"Input is dominated by URL pattern(s) with minimal surrounding text.",
        "log":   f"Matched timestamp, log-level, and/or PID patterns typical of log output.",
    }

    return {
        "input_type": best_type,
        "confidence": round(best_score, 2),
        "reasoning":  reasoning_map[best_type]
    }
    """
    Classifies `raw_input` using Claude and returns a result dict:

        {
            "input_type":  str,   # "email" | "url" | "log" | "unknown"
            "confidence":  float, # 0.0 – 1.0
            "reasoning":   str,   # one-sentence explanation
            "hint":        str,   # heuristic pre-check result (debug only)
            "raw_response": str   # the exact text Claude returned (debug only)
        }

    Raises:
        ValueError  — if `raw_input` is empty or not a string.
        RuntimeError — if Claude returns something that can't be parsed as JSON.
    """

    # ── Input validation ──────────────────────────────────────────────────────

    # Ensure the caller passed a non-empty string.
    # Catching this early gives a clear error message instead of an API failure.
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("raw_input must be a non-empty string.")

    # ── Heuristic hint (for logging / future short-circuit) ───────────────────

    hint = _heuristic_hint(raw_input)
    # hint is purely informational in v0 — we always proceed to the API.

    # ── Build the Anthropic client ────────────────────────────────────────────

    # anthropic.Anthropic() automatically reads ANTHROPIC_API_KEY from the
    # environment. You can also pass: anthropic.Anthropic(api_key="sk-...")
    # but using an env var is safer — no secrets in source code.
    client = anthropic.Anthropic()

    # ── Call the Claude API ───────────────────────────────────────────────────

    # client.messages.create() sends a single-turn (or multi-turn) request.
    # Parameters:
    #   model       — which Claude model to use (see MODEL constant above)
    #   max_tokens  — hard ceiling on the response length
    #   system      — the system-role string; sets Claude's persona + rules
    #   messages    — list of turn dicts; here we send one user turn
    response = client.messages.create(
        model=MODEL,
        max_tokens=MAX_TOKENS,
        system=SYSTEM_PROMPT,
        messages=[
            {
                "role": "user",
                # We inject the raw input directly as the user message.
                # No extra wrapping — the system prompt already told Claude
                # exactly what to do with whatever it receives.
                "content": raw_input
            }
        ]
    )

    # ── Extract the text from the response ───────────────────────────────────

    # response.content is a list of content blocks. For a text response it
    # looks like: [TextBlock(text="...", type="text")]
    # We grab the first block's .text attribute.
    raw_text = response.content[0].text.strip()
    # .strip() removes any accidental leading/trailing whitespace Claude added.

    # ── Parse the JSON ────────────────────────────────────────────────────────

    # Wrap the parse in a try/except so a malformed response gives a clear
    # error rather than a cryptic KeyError or AttributeError downstream.
    try:
        parsed = json.loads(raw_text)
        # json.loads() converts the JSON string into a Python dict.
    except json.JSONDecodeError as exc:
        # If Claude returned something unexpected (rare but possible),
        # surface both the raw text and the parse error.
        raise RuntimeError(
            f"Claude returned non-JSON output.\n"
            f"Raw response: {raw_text}\n"
            f"JSON error: {exc}"
        ) from exc

    # ── Validate expected keys ────────────────────────────────────────────────

    required_keys = {"input_type", "confidence", "reasoning"}
    missing = required_keys - parsed.keys()
    # Set subtraction: keys that are in required_keys but NOT in parsed.
    if missing:
        raise RuntimeError(
            f"Claude's JSON is missing keys: {missing}\n"
            f"Raw response: {raw_text}"
        )

    # ── Clamp confidence to [0.0, 1.0] ───────────────────────────────────────

    # Defensively ensure the float stays within the expected range,
    # even if the model returns 1.05 or -0.1 due to a quirk.
    parsed["confidence"] = max(0.0, min(1.0, float(parsed["confidence"])))

    # ── Attach debug fields ───────────────────────────────────────────────────

    parsed["hint"] = hint
    # The exact raw string Claude returned — useful when debugging edge cases.
    parsed["raw_response"] = raw_text

    return parsed
    # Returns the completed dict to the caller.

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — CLI entry point
# ─────────────────────────────────────────────────────────────────────────────
# When you run `python router_agent.py` directly (not imported as a module),
# Python sets __name__ to "__main__", so this block executes.
# When imported by another module, this block is skipped.

if __name__ == "__main__":

    # ── Sample test inputs ────────────────────────────────────────────────────
    # Three representative samples — one per target type.
    # Replace these with real inputs during integration testing.

    samples = [
        # 1. Email sample
        (
            "email",
            """\
From: attacker@evil.com
To: victim@company.com
Subject: Urgent: Reset your password now
Date: Mon, 10 Jun 2026 09:15:00 +0000

Dear User,

Your account has been compromised. Click the link below immediately:
http://evil.com/reset?token=abc123

Regards,
IT Security Team"""
        ),

        # 2. URL sample
        (
            "url",
            "http://malware-payload.ru/stage2/dropper.exe?campaign=phish_jun26"
        ),

        # 3. Log sample
        (
            "log",
            """\
2026-06-10T14:32:01Z host01 sshd[2391]: Failed password for root \
from 203.0.113.42 port 54312 ssh2
2026-06-10T14:32:03Z host01 sshd[2391]: Failed password for root \
from 203.0.113.42 port 54313 ssh2
2026-06-10T14:32:05Z host01 sshd[2391]: Failed password for root \
from 203.0.113.42 port 54314 ssh2"""
        ),
    ]

    # ── Run each sample and print the result ──────────────────────────────────

    for expected_type, sample_text in samples:
        # Print a divider and the expected type for easy visual scanning.
        print("=" * 60)
        print(f"Expected type : {expected_type}")
        print(f"Input preview : {sample_text[:80].replace(chr(10), ' ')}...")
        print()

        # Call the router and catch any runtime errors gracefully.
        try:
            result = route_input(sample_text)
        except (ValueError, RuntimeError) as err:
            print(f"[ERROR] {err}")
            continue
        # `continue` skips to the next sample if this one errored.

        # Pretty-print the result dict.
        print(f"  input_type  : {result['input_type']}")
        print(f"  confidence  : {result['confidence']:.2f}")
        # :.2f formats the float to two decimal places (e.g. 0.97).
        print(f"  reasoning   : {result['reasoning']}")
        print()

    print("=" * 60)
    print("Routing complete.")