# main.py
# Version 0 — AI Security Analyst Agent: CLI Entry Point
#
# PURPOSE:
#   The single executable the analyst runs.  It:
#     1. Accepts raw input from the terminal (multi-line supported).
#     2. Calls router_agent.route_input() to classify the input type.
#     3. Dispatches to the correct specialist agent.
#     4. Prints a clean, structured threat report.
#
# AGENT PIPELINE:
#
#   ┌─────────────────────────────────────────────────────┐
#   │                     main.py                         │
#   │  ┌─────────────┐      ┌─────────────────────────┐  │
#   │  │  User Input  │─────▶│  router_agent           │  │
#   │  └─────────────┘      │  route_input()           │  │
#   │                       │  → input_type            │  │
#   │                       │  → confidence            │  │
#   │                       └────────────┬────────────┘  │
#   │                                    │                │
#   │              ┌─────────────────────┼──────────────┐ │
#   │              ▼                     ▼              ▼ │
#   │        email_agent           url_agent        log_agent │
#   │        analyse_email()       analyse_url()    analyse_log() │
#   └─────────────────────────────────────────────────────┘
#
# USAGE:
#   python main.py
#   python main.py --file path/to/input.txt
#   echo "some input" | python main.py
#
# DESIGN PRINCIPLES:
#   - Pure Python stdlib — no third-party packages, no network calls.
#   - All agent imports are guarded so a missing file gives a clear error
#     rather than a cryptic ImportError traceback.
#   - Every section is documented at the same level as the specialist agents.
# ─────────────────────────────────────────────────────────────────────────────


# ── Standard library ──────────────────────────────────────────────────────────

import sys      # sys.argv for CLI arguments; sys.stdin for piped input;
                # sys.exit() to terminate with an error code.
import os       # os.path.isfile() to validate --file argument paths.
import textwrap # textwrap.indent() to visually indent multi-line reasoning text.


# ── Agent imports (guarded) ───────────────────────────────────────────────────
# Each import is wrapped in a try/except so that a missing agent file produces
# a clear, actionable error message rather than Python's default ImportError
# traceback, which can be confusing for non-Python users.

try:
    from agents.router_agent import route_input
except ImportError:
    print("[FATAL] router_agent.py not found. "
          "Ensure it is in the same directory as main.py.")
    sys.exit(1)
# sys.exit(1) terminates the process with exit code 1 (standard for errors).
# Code 0 means success; any non-zero code means failure.

try:
    from agents.email_agent import analyse_email
except ImportError:
    print("[FATAL] email_agent.py not found. "
          "Ensure it is in the same directory as main.py.")
    sys.exit(1)

try:
    from agents.url_agent import analyse_url
except ImportError:
    print("[FATAL] url_agent.py not found. "
          "Ensure it is in the same directory as main.py.")
    sys.exit(1)

try:
    from agents.log_agent import analyse_log
except ImportError:
    print("[FATAL] log_agent.py not found. "
          "Ensure it is in the same directory as main.py.")
    sys.exit(1)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 — Constants
# ─────────────────────────────────────────────────────────────────────────────

# Visual separator used between report sections.
# 65 characters wide — wide enough to be clear, narrow enough for most terminals.
SEPARATOR = "─" * 65

# Maps the router's input_type strings to their specialist analyse functions.
# Using a dict here (instead of if/elif) means adding a new agent in future
# only requires one line — an entry in this dict — rather than changes to
# the dispatch logic.
AGENT_DISPATCH = {
    "email": analyse_email,
    "url":   analyse_url,
    "log":   analyse_log,
}

# Risk label → terminal colour code (ANSI escape sequences).
# These work on Linux, macOS, and Windows Terminal.
# We fall back to no colour if the terminal doesn't support ANSI codes
# (see _colourise() in Section 2).
RISK_COLOURS = {
    "low":      "\033[92m",    # Bright green
    "medium":   "\033[93m",    # Bright yellow
    "high":     "\033[91m",    # Bright red
    "critical": "\033[1;91m",  # Bold bright red
}
COLOUR_RESET = "\033[0m"       # Resets all colour/style to terminal default.

# Minimum confidence from the router below which we warn the analyst.
# The specialist agent still runs — this is advisory only.
LOW_CONFIDENCE_THRESHOLD = 0.60


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2 — Display helpers
# ─────────────────────────────────────────────────────────────────────────────

def _supports_colour() -> bool:
    """
    Returns True if stdout is a real terminal that likely supports ANSI codes.

    sys.stdout.isatty() returns False when output is piped or redirected
    (e.g. `python main.py > report.txt`), which would write raw escape codes
    into the file — undesirable.  We disable colour in that case.
    """
    return sys.stdout.isatty()


def _colourise(text: str, label: str) -> str:
    """
    Wraps `text` in ANSI colour codes appropriate for `label`.

    Parameters:
        text  : the string to colour (typically the risk label itself)
        label : "low" | "medium" | "high" | "critical"

    Returns:
        The colour-wrapped string if the terminal supports ANSI codes,
        otherwise `text` unchanged.
    """
    if not _supports_colour():
        return text
    colour = RISK_COLOURS.get(label.lower(), "")
    # dict.get() with a default of "" means unknown labels get no colour
    # rather than raising a KeyError.
    if not colour:
        return text
    return f"{colour}{text}{COLOUR_RESET}"
    # f-string: open-colour-code + text + reset-code.


def _print_header():
    """
    Prints the application banner at startup.
    Shown once per session, not once per analysis.
    """
    print()
    print("╔" + "═" * 63 + "╗")
    print("║   AI Security Analyst Agent  —  v0                           ║")
    print("║   Pure Python · Offline · No Database · No API               ║")
    print("╚" + "═" * 63 + "╝")
    print()


def _print_report(input_type: str, confidence: float, result: dict):
    """
    Prints the formatted threat report to stdout.

    Parameters:
        input_type : str   — the type detected by the router ("email"|"url"|"log")
        confidence : float — the router's classification confidence
        result     : dict  — the specialist agent's full analysis report

    Output format:
        ─── INPUT CLASSIFICATION ────
          Input Type  : EMAIL  (confidence: 0.92)
        ─── THREAT ANALYSIS ─────────
          Risk Score  : 0.85
          Risk Label  : CRITICAL
          Reasoning   : ...
        ─── SUB-SIGNALS ─────────────   (url_agent and log_agent only)
          [pass_name]  0.55  — detail
        ─────────────────────────────
    """

    label = result.get("risk_label", "unknown")

    # ── Classification header ─────────────────────────────────────────────────
    print(SEPARATOR)
    print("  INPUT CLASSIFICATION")
    print(SEPARATOR)
    print(f"  Input Type  : {input_type.upper()}"
          f"  (router confidence: {confidence:.0%})")
    # :.0% formats 0.92 as "92%" — more readable than the raw float.

    # ── Threat analysis block ─────────────────────────────────────────────────
    print(SEPARATOR)
    print("  THREAT ANALYSIS")
    print(SEPARATOR)

    score_str  = f"{result.get('risk_score', 0.0):.2f}"
    # :.2f formats 0.85 as "0.85" — two decimal places, always.

    label_coloured = _colourise(label.upper(), label)
    # _colourise wraps the label in ANSI codes if the terminal supports them.

    print(f"  Risk Score  : {score_str}")
    print(f"  Risk Label  : {label_coloured}")
    print()

    # Wrap and indent the reasoning paragraph so long lines don't run off screen.
    reasoning_raw = result.get("reasoning", "No reasoning provided.")
    reasoning_wrapped = textwrap.fill(
        reasoning_raw,
        width=60,             # Maximum line width in characters.
        initial_indent="  ", # Two-space indent for the first line.
        subsequent_indent="  ",  # Same indent for continuation lines.
    )
    # textwrap.fill() re-flows the paragraph into lines of at most `width` chars.
    print("  Reasoning   :")
    print(reasoning_wrapped)

    # ── Sub-signals block ─────────────────────────────────────────────────────
    # url_agent and log_agent return a "signals" list; email_agent returns
    # named sub-analysis dicts instead.  We handle both shapes here.

    signals = result.get("signals")
    # dict.get() returns None if the key is absent — safe for email results.

    if signals:
        # url_agent / log_agent path: flat list of signal dicts.
        print()
        print(SEPARATOR)
        print("  SIGNALS FIRED")
        print(SEPARATOR)
        for sig in signals:
            # Each signal has "pass", "sub_score", and "detail" keys.
            pass_name  = sig.get("pass", "unknown")
            sub_score  = sig.get("sub_score", 0.0)
            detail     = sig.get("detail", "")
            # Truncate detail to 55 chars for compact display; full text is in reasoning.
            detail_short = (detail[:55] + "…") if len(detail) > 55 else detail
            print(f"  [{pass_name:<22}]  {sub_score:.2f}  {detail_short}")
            # :<22 left-aligns the pass name in a 22-character-wide field
            # so all sub_score columns line up vertically.

    else:
        # email_agent path: named sub-analysis dicts with their own structure.
        urgency     = result.get("urgency")
        links       = result.get("suspicious_links")
        credentials = result.get("credential_harvest")

        if any([urgency, links, credentials]):
            print()
            print(SEPARATOR)
            print("  EMAIL SUB-ANALYSIS")
            print(SEPARATOR)

        if urgency and urgency.get("count", 0) > 0:
            print(f"  Urgency language   : {urgency['count']} match(es)"
                  f"  (sub_score: {urgency['sub_score']:.2f})")

        if links and links.get("flagged_count", 0) > 0:
            print(f"  Suspicious links   : {links['flagged_count']} flagged"
                  f" of {len(links.get('urls_found', []))} found"
                  f"  (sub_score: {links['sub_score']:.2f})")

        if credentials and credentials.get("count", 0) > 0:
            print(f"  Credential harvest : {credentials['count']} match(es)"
                  f"  (sub_score: {credentials['sub_score']:.2f})")

    print(SEPARATOR)
    print()


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — Input collection
# ─────────────────────────────────────────────────────────────────────────────

def _collect_input() -> str:
    """
    Collects raw input text from one of three sources, in priority order:

      1. --file <path>   : reads the entire file at the given path.
      2. Piped stdin     : reads all of stdin if it is not a terminal
                           (e.g. `echo "..." | python main.py`).
      3. Interactive     : prompts the analyst to type or paste input,
                           finishing on a blank line or Ctrl-D / Ctrl-Z.

    Returns:
        str — the collected input text, stripped of leading/trailing whitespace.

    Raises:
        SystemExit — if --file is given but the path does not exist.
    """

    # ── Source 1: --file argument ─────────────────────────────────────────────
    # sys.argv is a list: ["main.py", "--file", "path.txt", ...]
    # We look for "--file" and take the next element as the path.
    if "--file" in sys.argv:
        idx = sys.argv.index("--file")
        # .index() returns the position of "--file" in the list.
        if idx + 1 >= len(sys.argv):
            # "--file" was the last argument with no path following it.
            print("[ERROR] --file requires a path argument.  "
                  "Usage: python main.py --file path/to/input.txt")
            sys.exit(1)
        filepath = sys.argv[idx + 1]
        if not os.path.isfile(filepath):
            # os.path.isfile() returns False if the path doesn't exist
            # or is a directory.
            print(f"[ERROR] File not found: {filepath}")
            sys.exit(1)
        with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
            # encoding="utf-8" handles modern log files.
            # errors="replace" substitutes a replacement character (?) for
            # bytes that can't be decoded, rather than raising an exception.
            return fh.read().strip()

    # ── Source 2: Piped stdin ─────────────────────────────────────────────────
    if not sys.stdin.isatty():
        # isatty() is False when stdin is a pipe or redirect.
        # sys.stdin.read() reads all piped data at once.
        return sys.stdin.read().strip()

    # ── Source 3: Interactive multi-line prompt ───────────────────────────────
    print("Paste or type your input below.")
    print("Press ENTER twice (blank line) to analyse, or Ctrl-C to quit.")
    print(SEPARATOR)

    lines = []
    try:
        while True:
            line = input()
            # input() reads one line (without the trailing newline).
            if line == "":
                # An empty line signals the end of input.
                if lines:
                    # Only stop if we've collected at least one non-empty line.
                    break
                # If no content yet, ignore the blank line and keep waiting.
            else:
                lines.append(line)
    except (EOFError, KeyboardInterrupt):
        # EOFError  : raised by input() when Ctrl-D (Unix) or Ctrl-Z (Windows)
        #             is pressed — standard "end of file" signal.
        # KeyboardInterrupt : raised by Ctrl-C — user wants to quit.
        print()
        print("Input cancelled.")
        sys.exit(0)
        # sys.exit(0) — clean exit, not an error.

    return "\n".join(lines).strip()
    # "\n".join() re-assembles the lines list back into a multi-line string
    # with Unix-style newlines, which all three agents expect.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — Dispatcher
# ─────────────────────────────────────────────────────────────────────────────

def _dispatch(raw_input: str) -> None:
    """
    Orchestrates the full analysis pipeline for one input:
      1. Calls the router to classify the input.
      2. Warns the analyst if classification confidence is low.
      3. Looks up the correct specialist agent in AGENT_DISPATCH.
      4. Calls the specialist agent.
      5. Passes the results to the report printer.

    Parameters:
        raw_input : str — the text the analyst submitted.

    Returns:
        None — all output is printed directly.

    Does not raise exceptions — all errors are caught and printed as
    [ERROR] messages so the CLI remains stable.
    """

    # ── Step 1: Route ─────────────────────────────────────────────────────────
    print()
    print(f"  Classifying input…")

    try:
        route = route_input(raw_input)
    except (ValueError, RuntimeError) as exc:
        # route_input raises ValueError for empty input,
        # RuntimeError for unexpected failures.
        print(f"[ERROR] Router failed: {exc}")
        return
    # `return` exits _dispatch() early; the while loop in main() continues.

    input_type = route["input_type"]
    confidence = route["confidence"]
    router_reasoning = route.get("reasoning", "")

    print(f"  Detected    : {input_type.upper()}  "
          f"(confidence: {confidence:.0%})")

    # ── Step 2: Low-confidence warning ───────────────────────────────────────
    if confidence < LOW_CONFIDENCE_THRESHOLD:
        print()
        print(f"  ⚠  Low confidence ({confidence:.0%}).  "
              f"Router reasoning: {router_reasoning}")
        print(f"     Proceeding with '{input_type}' agent anyway.")
    # This is a warning, not a fatal error — the analyst may still want
    # the analysis even if the router is uncertain.

    # ── Step 3: Handle 'unknown' type ────────────────────────────────────────
    if input_type == "unknown":
        # No specialist agent exists for 'unknown'.
        # We print what the router said and ask the analyst to clarify.
        print()
        print(SEPARATOR)
        print("  INPUT CLASSIFICATION")
        print(SEPARATOR)
        print(f"  Input Type  : UNKNOWN  (confidence: {confidence:.0%})")
        print()
        print("  The router could not confidently classify this input.")
        print(f"  Router note : {router_reasoning}")
        print()
        print("  Tip: Ensure the input is a complete email, a single URL,")
        print("  or at least one log line with a timestamp or status code.")
        print(SEPARATOR)
        print()
        return

    # ── Step 4: Look up the specialist agent ──────────────────────────────────
    agent_fn = AGENT_DISPATCH.get(input_type)
    # dict.get() returns None for any type not in AGENT_DISPATCH.
    # In practice this only happens if the router returns a type we haven't
    # mapped yet (future-proofing).

    if agent_fn is None:
        print(f"[ERROR] No specialist agent registered for type '{input_type}'.")
        print("        Update the AGENT_DISPATCH dict in main.py to add one.")
        return

    # ── Step 5: Run the specialist agent ──────────────────────────────────────
    print(f"  Running     : {input_type}_agent…")
    print()

    try:
        result = agent_fn(raw_input)
        # agent_fn is one of: analyse_email, analyse_url, analyse_log.
        # They all accept the raw input string and return a report dict.
    except ValueError as exc:
        print(f"[ERROR] {input_type} agent validation error: {exc}")
        return
    except Exception as exc:
        # Broad catch here is intentional for CLI stability — we never want
        # an unhandled exception to crash the session and lose the user's input.
        print(f"[ERROR] {input_type} agent raised an unexpected error: {exc}")
        return

    # ── Step 6: Print the report ───────────────────────────────────────────────
    _print_report(input_type, confidence, result)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — Main loop
# ─────────────────────────────────────────────────────────────────────────────

def main():
    """
    Top-level function that runs the CLI session.

    Two modes:
      A. Single-shot  : input comes from --file or a pipe (stdin is not a tty).
                        Analyse once and exit.
      B. Interactive  : prompt the analyst in a loop until they type 'exit'
                        or press Ctrl-C.

    Separating these modes avoids an infinite loop when the tool is used
    non-interactively in a script or CI pipeline.
    """

    _print_header()

    # ── Mode A: Single-shot (file or pipe) ────────────────────────────────────
    # If stdin is not a tty, or --file was given, we have a non-interactive
    # source.  Analyse once and exit cleanly.
    single_shot = ("--file" in sys.argv) or (not sys.stdin.isatty())
    # The parentheses make the compound condition explicit and readable.

    if single_shot:
        raw_input = _collect_input()
        if not raw_input:
            print("[ERROR] Input is empty. Nothing to analyse.")
            sys.exit(1)
        _dispatch(raw_input)
        sys.exit(0)
        # sys.exit(0) — clean exit after single analysis.

    # ── Mode B: Interactive loop ───────────────────────────────────────────────
    # Print usage hints once at the start of an interactive session.
    print("  Commands:")
    print("    Type or paste input, then press ENTER twice to analyse.")
    print("    Type  exit  and press ENTER to quit.")
    print("    Use   --file path/to/file.txt  on the command line")
    print("          to analyse a file non-interactively.")
    print()

    while True:
        # ── Check for exit command ────────────────────────────────────────────
        # We peek at the first line of input before committing to full
        # multi-line collection, so the analyst can type "exit" quickly.
        try:
            print(SEPARATOR)
            first_line = input("  > ").strip()
            # input("  > ") prints the prompt string and waits for a line.
            # .strip() removes leading/trailing whitespace.
        except (EOFError, KeyboardInterrupt):
            # Ctrl-D or Ctrl-C in the prompt → clean exit.
            print()
            print("  Goodbye.")
            sys.exit(0)

        if first_line.lower() in ("exit", "quit", "q"):
            # Normalise to lowercase so EXIT, Quit, q all work.
            print("  Goodbye.")
            sys.exit(0)

        if not first_line:
            # Analyst pressed Enter without typing anything — skip silently.
            continue

        # ── Collect the rest of the input ─────────────────────────────────────
        # The first line is already captured above.  If the input is a single
        # URL or a one-liner log entry, it may be complete already.
        # We collect additional lines until a blank line is entered.
        additional_lines = []
        try:
            print("  (Continue pasting, then press ENTER twice when done.)")
            while True:
                line = input()
                if line == "":
                    break   # Blank line = end of input.
                additional_lines.append(line)
        except (EOFError, KeyboardInterrupt):
            # Ctrl-D/Ctrl-C mid-paste → treat collected lines as complete input.
            pass

        # Reconstruct the full input from the first line + any additional lines.
        all_lines = [first_line] + additional_lines
        raw_input = "\n".join(all_lines).strip()

        if not raw_input:
            # Edge case: all lines were whitespace after stripping.
            print("  [WARN] Empty input. Please paste some content to analyse.")
            continue

        # ── Dispatch to the pipeline ───────────────────────────────────────────
        _dispatch(raw_input)
        # After printing the report, the while loop repeats and prompts
        # the analyst for the next input — no restart required.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 — Entry guard
# ─────────────────────────────────────────────────────────────────────────────
# Python sets __name__ to "__main__" only when this file is executed directly.
# When main.py is imported by another module (e.g. a test suite), main() is
# NOT called automatically — this guard prevents unintended side effects.

if __name__ == "__main__":
    main()