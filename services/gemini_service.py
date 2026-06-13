# services/gemini_service.py
# AI Security Analyst Agent — Gemini 2.5 Flash enrichment layer
#
# PURPOSE:
#   Takes the structured output already produced by the offline agents
#   (router, email, url, log) and asks Gemini 2.5 Flash to enrich it with:
#     - threat_type        : canonical attack category name
#     - attack_explanation : plain-English explanation of what the attack does
#     - mitigation         : concrete remediation steps
#
# WHY A SEPARATE SERVICE FILE:
#   The core agents are intentionally offline and dependency-free.
#   Gemini enrichment is an optional second pass — keeping it in its own
#   file means the rest of the project never imports google-genai, and
#   you can disable or swap this layer without touching any agent code.
#
# DEPENDENCIES (install before use):
#   pip install google-genai python-dotenv
#
# ENVIRONMENT:
#   Create a .env file in the project root (next to app.py) with:
#     GEMINI_API_KEY=your_key_here
#
# USAGE:
#   from services.gemini_service import analyze_security_findings
#
#   result = analyze_security_findings({
#       "input_type": "log",
#       "risk_score":  0.90,
#       "risk_label":  "critical",
#       "signals":     [...],   # list of signal dicts from the specialist agent
#       "raw_input":   "..."    # the original text that was analysed
#   })
#   # result → { "threat_type": "...", "attack_explanation": "...", "mitigation": "..." }
# ─────────────────────────────────────────────────────────────────────────────


# ── Standard library ──────────────────────────────────────────────────────────

import os       # os.getenv() reads environment variables.
import json     # Fallback JSON parsing when the SDK returns raw text.
import logging  # Structured logging — better than bare print() in a service.

# ── Third-party ───────────────────────────────────────────────────────────────

from dotenv import load_dotenv
# load_dotenv() reads key=value pairs from a .env file and writes them
# into os.environ so the rest of the process can read them with os.getenv().
# It is a no-op if the file doesn't exist — safe to call unconditionally.

from google import genai
# The official Google Gen AI Python SDK.
# pip install google-genai

from google.genai import types
# types contains GenerateContentConfig and other config dataclasses.

from pydantic import BaseModel, Field
# BaseModel is the base class for Pydantic data models.
# We use it to define the exact JSON schema we want Gemini to produce,
# which the SDK passes as response_schema to the API.
# pip install pydantic  (already a transitive dependency of google-genai)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 — Environment setup
# ─────────────────────────────────────────────────────────────────────────────

load_dotenv()
# Reads .env from the current working directory (or any parent).
# Must be called before os.getenv() so the variables are populated.
# If GEMINI_API_KEY is already in the environment (e.g. set in a shell or
# a deployment secret manager), load_dotenv() will not overwrite it.

logger = logging.getLogger(__name__)
# __name__ evaluates to "services.gemini_service" when imported as a module,
# which makes it easy to filter this logger's output in log configuration.
# The caller (app.py or main.py) is responsible for calling
# logging.basicConfig() — we don't configure the root logger here.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2 — Constants
# ─────────────────────────────────────────────────────────────────────────────

MODEL = "gemini-2.5-flash"
# The model string used in every generate_content call.
# Defined as a constant so upgrading to a future model version
# is a one-line change here rather than a search-and-replace.

MAX_OUTPUT_TOKENS = 2048
# Upper bound on Gemini's response length.
# Our three output fields are prose paragraphs; 1024 tokens is generous
# without risking runaway output costs.

# Maximum number of characters from raw_input included in the prompt.
# Security logs can be large; we truncate to keep the prompt focused and
# avoid hitting token limits or sending unnecessary data to an external API.
RAW_INPUT_PREVIEW_CHARS = 800


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — Pydantic response schema
# ─────────────────────────────────────────────────────────────────────────────

class SecurityAnalysis(BaseModel):
    """
    Defines the exact JSON structure Gemini must return.

    The SDK serialises this Pydantic model into a JSON Schema and passes it
    to the Gemini API as response_schema.  Combined with
    response_mime_type="application/json", this forces the model to produce
    output that matches the schema — no markdown, no prose wrapper.
    """

    threat_type: str = Field(
        description=(
            "Canonical name for the attack category, e.g. "
            "'SSH Brute Force', 'SQL Injection', 'Phishing', "
            "'Directory Traversal', 'Port Scan', 'Privilege Escalation'. "
            "Use an established taxonomy term. Maximum 60 characters."
        )
    )
    # Field() lets us attach a description that becomes part of the JSON Schema.
    # Gemini reads these descriptions as guidance when generating each field.

    attack_explanation: str = Field(
        description=(
            "2–4 sentence plain-English explanation of what this attack does, "
            "how it works, and why it is dangerous. "
            "Write for a technical but non-specialist audience. "
            "Reference the specific signals found in this input."
        )
    )

    mitigation: str = Field(
        description=(        
        "Exactly 3 remediation steps. "
        "Use a numbered list. "
        "Maximum 1 sentence per step. "
        "Keep the response concise and actionable."
        )
    )


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — Prompt builder
# ─────────────────────────────────────────────────────────────────────────────

def _build_prompt(findings: dict) -> str:
    """
    Constructs the user-turn prompt sent to Gemini.

    Parameters:
        findings : dict — the caller-supplied analysis dict with keys:
                          input_type, risk_score, risk_label, signals, raw_input

    Returns:
        str — a fully formatted prompt string.

    Design notes:
        - The prompt is structured as a briefing rather than a question.
          Security analysts don't ask "what is this?" — they say "here is what
          we found, now give me the context and remediation."
        - Signal details are formatted as a bullet list so Gemini sees the
          specific evidence rather than just the summary.
        - raw_input is truncated to RAW_INPUT_PREVIEW_CHARS to keep the prompt
          focused; the signals already capture the key patterns.
    """

    input_type  = findings.get("input_type",  "unknown")
    risk_score  = findings.get("risk_score",   0.0)
    risk_label  = findings.get("risk_label",  "unknown")
    signals     = findings.get("signals",     [])
    raw_input   = findings.get("raw_input",   "")

    # ── Format the signals list ───────────────────────────────────────────────
    if signals:
        # Each signal dict has at minimum "pass" and "detail" keys.
        signal_lines = "\n".join(
            f"  • [{s.get('pass', 'unknown')}] {s.get('detail', '')}"
            for s in signals
        )
        # List comprehension inside join: one bullet per signal.
    else:
        signal_lines = "  • No specific signals recorded (router classification only)."

    # ── Truncate raw_input ────────────────────────────────────────────────────
    if len(raw_input) > RAW_INPUT_PREVIEW_CHARS:
        raw_preview = raw_input[:RAW_INPUT_PREVIEW_CHARS] + "\n[... truncated ...]"
        # Explicit truncation marker so Gemini knows the input continues.
    else:
        raw_preview = raw_input

    # ── Assemble the prompt ───────────────────────────────────────────────────
    # Triple-quoted f-string — preserves newlines for readability in the prompt.
    prompt = f"""You are a senior cybersecurity analyst. A security monitoring
system has analysed the following input and produced the findings below.
Your job is to enrich those findings with expert context.

=== ANALYSIS FINDINGS ===
Input type  : {input_type}
Risk score  : {risk_score:.2f} / 1.00
Risk label  : {risk_label.upper()}

Signals detected:
{signal_lines}

=== RAW INPUT (first {RAW_INPUT_PREVIEW_CHARS} characters) ===
{raw_preview}

=== YOUR TASK ===
Based on the findings above, provide:

1. threat_type        — the canonical attack category name (e.g. "SSH Brute Force").
2. attack_explanation — 2–4 sentences explaining what this attack is, how it
                        works mechanically, and why it is dangerous in this context.
3. 3. mitigation — exactly 3 remediation steps.
                    Use a numbered list.
                    Maximum 1 sentence per step.
                    Keep the advice concise and actionable.

Be specific. Reference the signals and raw input where relevant.
Do not repeat the findings verbatim — add expert context.
"""
    # The schema enforcement (response_schema=SecurityAnalysis) means we don't
    # need to say "respond only in JSON" — the API guarantees it.

    return prompt.strip()
    # .strip() removes the leading newline from the triple-quoted string.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — Client factory
# ─────────────────────────────────────────────────────────────────────────────

def _get_client() -> genai.Client:
    """
    Reads GEMINI_API_KEY from the environment and returns a configured
    genai.Client instance.

    Raises:
        EnvironmentError — if GEMINI_API_KEY is missing or empty.

    A factory function (rather than a module-level client) means the key is
    read at call-time, not at import-time.  This matters for testing (you can
    set the env var after import) and for environments where secrets are
    injected after process start.
    """

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    # os.getenv() returns None if the variable is absent; we default to ""
    # and .strip() removes accidental whitespace from copy-paste errors.

    if not api_key:
        raise EnvironmentError(
            "GEMINI_API_KEY is not set. "
            "Add it to your .env file or export it as an environment variable."
        )

    return genai.Client(api_key=api_key)
    # genai.Client stores the key and uses it for every subsequent API call.
    # It does not make a network request at construction time.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 — Public interface
# ─────────────────────────────────────────────────────────────────────────────

def analyze_security_findings(findings: dict) -> dict:
    """
    Calls Gemini 2.5 Flash to enrich offline agent findings with expert context.

    Parameters:
        findings : dict — must contain:
            "input_type"  : str   — "email" | "url" | "log" | "unknown"
            "risk_score"  : float — 0.0–1.0 from the specialist agent
            "risk_label"  : str   — "low" | "medium" | "high" | "critical"
            "signals"     : list  — signal dicts from the specialist agent
                                    (each has "pass", "detail", "sub_score")
            "raw_input"   : str   — the original text that was analysed

    Returns:
        dict with keys:
            "threat_type"        : str — canonical attack category name
            "attack_explanation" : str — plain-English explanation
            "mitigation"         : str — numbered remediation steps

    Raises:
        EnvironmentError — GEMINI_API_KEY is missing (propagated from _get_client).
        ValueError       — findings dict is missing required keys.
        RuntimeError     — Gemini API call failed after all retries, or the
                           response could not be parsed into the expected schema.

    Error handling strategy:
        We catch specific exception types and re-raise as RuntimeError with
        a message that includes the original error.  This lets callers
        (app.py, main.py) handle all Gemini errors with a single except clause
        without needing to import google.genai exception types themselves.
    """

    # ── Input validation ──────────────────────────────────────────────────────

    required_keys = {"input_type", "risk_score", "risk_label", "signals", "raw_input"}
    missing = required_keys - findings.keys()
    # Set subtraction: keys that are required but absent from findings.
    if missing:
        raise ValueError(
            f"findings dict is missing required keys: {sorted(missing)}"
        )

    # ── Build the client and prompt ───────────────────────────────────────────

    client = _get_client()
    # May raise EnvironmentError — propagated to caller.

    prompt = _build_prompt(findings)
    logger.debug("Gemini prompt built (%d chars)", len(prompt))
    # logger.debug writes only when the log level is DEBUG — zero overhead
    # in production where the level is typically INFO or WARNING.

    # ── Configure structured output ───────────────────────────────────────────

    config = types.GenerateContentConfig(
        response_mime_type="application/json",
        # Tells the API to return raw JSON, not markdown-fenced JSON.
        # Without this, the model might wrap the JSON in ```json ... ```.

        response_schema=SecurityAnalysis,
        # The Pydantic model is converted to a JSON Schema by the SDK.
        # The API uses this schema to constrain token sampling so the output
        # always matches the shape — no post-processing needed.

        max_output_tokens=MAX_OUTPUT_TOKENS,
        # Hard ceiling on response length.

        temperature=0.2,
        # Low temperature → more focused, deterministic output.
        # 0.0 would be fully greedy; 0.2 allows slight variation while
        # keeping the analysis consistent across repeated calls.
    )

    # ── Call the API ──────────────────────────────────────────────────────────

    try:
        response = client.models.generate_content(
            model=MODEL,
            contents=prompt,
            # contents accepts a plain string for single-turn requests.
            # The SDK wraps it in the correct Content/Part structure.
            config=config,
        )
        
    except Exception as exc:
        # We catch the broad Exception here because the SDK can raise several
        # different exception types (google.api_core.exceptions.*, httpx errors,
        # etc.) and we don't want callers to depend on google-genai internals.
        logger.error("Gemini API call failed: %s", exc)
        raise RuntimeError(f"Gemini API call failed: {exc}") from exc
        # `from exc` preserves the original traceback for debugging
        # while presenting a simpler exception type to callers.

    # ── Extract and validate the response ────────────────────────────────────

    raw_text = ""
    # Pre-initialised so the except block can reference it if parsing fails.

    try:
        parsed = response.parsed

    except (AttributeError, ValueError) as exc:
        # AttributeError : response.text doesn't exist (empty response).
        # ValueError      : json.loads() failed — malformed JSON.
        logger.error(
            "Failed to parse Gemini response. raw_text=%r error=%s",
            raw_text[:200],   # Log only the first 200 chars to avoid log spam.
            exc,
        )
        raise RuntimeError(
            f"Gemini returned an unparseable response: {exc}. "
            f"Raw text (first 200 chars): {raw_text[:200]!r}"
        ) from exc

    # ── Validate expected keys are present ────────────────────────────────────

    expected_keys = {"threat_type", "attack_explanation", "mitigation"}
    parsed_dict = parsed.model_dump()
    missing_keys = expected_keys - parsed_dict.keys()
    if missing_keys:
        logger.error(
            "Gemini response missing keys %s. parsed=%r",
            missing_keys,
            parsed,
        )
        raise RuntimeError(
            f"Gemini response is missing expected keys: {sorted(missing_keys)}. "
            f"Got: {list(parsed.keys())}"
        )

    # ── Return only the three expected keys ───────────────────────────────────

    result = {
    "threat_type": parsed.threat_type,
    "attack_explanation": parsed.attack_explanation,
    "mitigation": parsed.mitigation,
    }
    # str() coerces in case the model returned a non-string (shouldn't happen
    # with schema enforcement, but defensive coercion costs nothing).
    # .strip() removes any stray leading/trailing whitespace.

    logger.info(
        "Gemini analysis complete. threat_type=%r input_type=%s risk_label=%s",
        result["threat_type"],
        findings.get("input_type"),
        findings.get("risk_label"),
    )

    return result


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 7 — CLI smoke test
# ─────────────────────────────────────────────────────────────────────────────
# Run with: python services/gemini_service.py
# Requires GEMINI_API_KEY in .env or the environment.

if __name__ == "__main__":

    import pprint
    # pprint.pprint() formats nested dicts for readable terminal output.

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        # asctime  : human-readable timestamp
        # levelname: INFO, WARNING, ERROR — padded to 8 chars for alignment
        # name     : "services.gemini_service" — identifies the source
    )

    # ── Sample findings (as would be produced by log_agent.py) ───────────────
    sample_findings = {
        "input_type": "log",
        "risk_score":  0.90,
        "risk_label":  "critical",
        "signals": [
            {
                "pass":      "brute_force",
                "detail":    "Brute-force indicators: 7 distinct failure pattern(s) matched; "
                             "6 failures from single IP 185.220.101.42.",
                "sub_score": 0.55,
            },
            {
                "pass":      "privilege_escalation",
                "detail":    "Privilege escalation indicators: 3 escalation pattern(s) matched; "
                             "sudo failure(s) followed by successful command execution detected.",
                "sub_score": 0.60,
            },
        ],
        "raw_input": (
            "Jun 10 02:00:01 prod-db sshd[8812]: Failed password for www-data "
            "from 185.220.101.42 port 60001 ssh2\n"
            "Jun 10 02:00:09 prod-db sshd[8812]: Accepted password for www-data "
            "from 185.220.101.42 port 60005 ssh2\n"
            "Jun 10 02:00:20 prod-db sudo: www-data : TTY=pts/0 ; USER=root ; "
            "COMMAND=/bin/bash\n"
            "Jun 10 02:00:21 prod-db sudo: pam_unix(sudo:session): session opened "
            "for user root by www-data(uid=0)"
        ),
    }

    print("=" * 65)
    print("Sending findings to Gemini 2.5 Flash for enrichment…")
    print("=" * 65)

    try:
        result = analyze_security_findings(sample_findings)
        print()
        pprint.pprint(result, width=65)
        print()
        print("=" * 65)
        print("Enrichment complete.")

    except EnvironmentError as e:
        print(f"\n[CONFIG ERROR] {e}")
        print("Create a .env file with: GEMINI_API_KEY=your_key_here")

    except (ValueError, RuntimeError) as e:
        print(f"\n[ERROR] {e}")