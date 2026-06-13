# app.py
# Version 0 — AI Security Analyst Agent: Flask API
#
# PURPOSE:
#   Exposes the existing agent pipeline over HTTP so any HTTP client
#   (browser, curl, Postman, another service) can submit input and
#   receive a structured JSON threat report.
#
# ENDPOINTS:
#   GET  /          — health check; returns agent status and API contract.
#   POST /analyze   — accepts JSON input, routes it, returns analysis.
#
# AGENT PIPELINE (unchanged from main.py):
#
#   HTTP POST /analyze
#        │
#        ▼
#   router_agent.route_input()
#        │
#        ├─ "email" ──▶ email_agent.analyse_email()
#        ├─ "url"   ──▶ url_agent.analyse_url()
#        ├─ "log"   ──▶ log_agent.analyse_log()
#        └─ "unknown"─▶ returns classification result only (no specialist run)
#        │
#        ▼
#   JSON response
#
# USAGE:
#   pip install flask
#   python app.py
#   curl -X POST http://127.0.0.1:5000/analyze \
#        -H "Content-Type: application/json" \
#        -d '{"input": "Failed password for root from 1.2.3.4"}'
#
# DESIGN PRINCIPLES:
#   - Flask is the only third-party dependency.
#   - All agent code is reused exactly as-is — app.py is a thin HTTP wrapper.
#   - Every error condition returns a consistent JSON error envelope so
#     callers never receive an HTML error page.
#   - No globals are mutated between requests; the app is stateless.
# ─────────────────────────────────────────────────────────────────────────────


# ── Third-party ───────────────────────────────────────────────────────────────

from flask import Flask, request, jsonify, render_template
# Flask   : the application factory and decorator registry.
# request : the thread-local proxy that holds the current HTTP request data.
# jsonify : serialises a Python dict to a JSON response with the correct
#           Content-Type header (application/json).


# ── Agent imports ─────────────────────────────────────────────────────────────
# Imported at module level so missing files are caught at startup, not at the
# first request.  Flask will print a clear traceback and refuse to start if
# any import fails — better than a 500 error at runtime.

from agents.email_agent  import analyse_email
from agents.url_agent    import analyse_url
from agents.router_agent import route_input
from agents.log_agent    import analyse_log
from services.gemini_service import analyze_security_findings

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 — Application factory
# ─────────────────────────────────────────────────────────────────────────────

# Flask(__name__) creates the application instance.
# __name__ tells Flask where to find templates and static files relative to
# this file — not used here, but it is the standard Flask convention and
# matters if templates are added later.
app = Flask(__name__)

# Maps the router's input_type strings to their specialist analyse functions.
# Identical to AGENT_DISPATCH in main.py — one dict, zero if/elif chains.
# Adding a new agent only requires one new entry here.
AGENT_DISPATCH = {
    "email": analyse_email,
    "url":   analyse_url,
    "log":   analyse_log,
}


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2 — Helper: uniform JSON error response
# ─────────────────────────────────────────────────────────────────────────────

def _error(message: str, status: int = 400) -> tuple:
    """
    Returns a Flask response tuple for an error condition.

    Parameters:
        message : str — human-readable explanation of what went wrong.
        status  : int — HTTP status code (default 400 Bad Request).

    Returns:
        (Response, int) — Flask unpacks this tuple into (body, status_code).

    Using a helper ensures every error in the app has the same JSON shape:
        { "error": true, "message": "..." }
    Callers never receive an HTML error page or an inconsistent structure.
    """
    return jsonify({"error": True, "message": message}), status
    # jsonify() sets Content-Type: application/json automatically.
    # The second element of the tuple sets the HTTP status code.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — GET / — health check
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/", methods=["GET"])
def index():
    """
    Health check endpoint.

    Returns a JSON document describing:
      - The service status ("ok").
      - Which agents are loaded and ready.
      - The exact contract for POST /analyze.

    This endpoint exists so monitoring tools, load balancers, and developers
    can verify the service is up without needing to submit real input.

    HTTP 200 on success (always, as long as Flask is running).
    """
    return render_template("index.html")
    # The explicit 200 is not strictly necessary (Flask defaults to 200),
    # but it makes the intent clear when reading the code.


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — POST /analyze — main analysis endpoint
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Accepts a JSON body with an "input" key, runs the full agent pipeline,
    and returns a structured threat analysis report.

    Request:
        Content-Type: application/json
        Body:  { "input": "<raw email | URL | log text>" }

    Success response (HTTP 200):
        {
            "input_type":  str,    // "email" | "url" | "log" | "unknown"
            "confidence":  float,  // router classification confidence
            "risk_score":  float,  // 0.00–1.00
            "risk_label":  str,    // "low" | "medium" | "high" | "critical"
            "reasoning":   str,    // human-readable summary
            "detail":      dict    // full specialist agent report
        }

    For "unknown" input_type, risk_score and risk_label are omitted and
    "detail" contains only the router's reasoning.

    Error responses:
        400 — missing Content-Type, missing "input" key, empty input, or
              validation failure inside an agent.
        422 — router or agent raised an unexpected runtime error.
        500 — unhandled exception (should never occur in normal operation).
    """

    # ── Step 1: Parse the request body ────────────────────────────────────────

    # request.get_json() parses the body as JSON.
    # silent=True suppresses the default 400 error Flask would raise on a
    # malformed JSON body — we handle the None case ourselves for a cleaner
    # error message.
    body = request.get_json(silent=True)

    if body is None:
        # The body was empty, not valid JSON, or Content-Type was wrong.
        return _error(
            "Request body must be valid JSON with "
            "Content-Type: application/json.",
            400,
        )

    raw_input = body.get("input")
    # dict.get() returns None if the key is absent — safe, no KeyError.

    if raw_input is None:
        return _error(
            'Missing required field "input" in request body.  '
            'Send: {"input": "your text here"}',
            400,
        )

    if not isinstance(raw_input, str) or not raw_input.strip():
        # Guard against non-string types (e.g. {"input": 42}) and blank strings.
        return _error(
            '"input" must be a non-empty string.',
            400,
        )

    raw_input = raw_input.strip()
    # .strip() removes leading/trailing whitespace so agents get clean input.

    # ── Step 2: Route the input ───────────────────────────────────────────────

    try:
        route = route_input(raw_input)
    except ValueError as exc:
        # route_input raises ValueError for empty/invalid input.
        # We already validated above, but a belt-and-suspenders check
        # protects against edge cases the validator missed.
        return _error(f"Router validation error: {exc}", 400)
    except RuntimeError as exc:
        # RuntimeError from router_agent (offline mode never raises this,
        # but the online mode with Claude API can).
        return _error(f"Router error: {exc}", 422)

    input_type = route["input_type"]
    # "email" | "url" | "log" | "unknown"
    confidence = route["confidence"]
    # float 0.0–1.0

    # ── Step 3: Handle "unknown" classification ───────────────────────────────

    if input_type == "unknown":
        # No specialist agent exists for "unknown".
        # Return the router's verdict so the caller can decide what to do.
        return jsonify({
            "input_type": "unknown",
            "confidence": confidence,
            "risk_score": None,
            # None serialises to JSON null — explicit absence of a value.
            "risk_label": None,
            "reasoning":  route.get("reasoning", "Input could not be classified."),
            "detail":     {},
            # Empty dict — no specialist analysis was performed.
        }), 200

    # ── Step 4: Dispatch to the specialist agent ──────────────────────────────

    agent_fn = AGENT_DISPATCH.get(input_type)
    # Returns None for any type not in the dict (future-proofing).

    if agent_fn is None:
        # Router returned a type we have no agent for yet.
        return _error(
            f"No specialist agent registered for input type '{input_type}'. "
            f"Add it to AGENT_DISPATCH in app.py.",
            422,
        )

    try:
        result = agent_fn(raw_input)
        try:
            print("ABOUT TO CALL GEMINI")
            gemini_result = analyze_security_findings({
                "input_type": input_type,
                "risk_score": result["risk_score"],
                "risk_label": result["risk_label"],
                "signals": result["signals"],
                "raw_input": raw_input,
            })
            print("GEMINI CALL SUCCESSFULL")

            result.update(gemini_result)

        except Exception as exc:
            print(f"Gemini Error: {exc}")
            print("=" * 60)
            print("GEMINI ERROR")
            print(repr(exc))
            print("=" * 60)

            result["threat_type"] = "Unknown"
            result["attack_explanation"] = f"Gemini failed: {exc}"
            result["mitigation"] = "Review manually."   
        # agent_fn is one of: analyse_email, analyse_url, analyse_log.
        # All three accept the raw string and return a report dict.
    except ValueError as exc:
        return _error(f"{input_type} agent validation error: {exc}", 400)
    except Exception as exc:
        # Broad catch for CLI stability — unexpected agent failures become
        # a 422 Unprocessable Entity rather than an unhandled 500.
        return _error(
            f"{input_type} agent raised an unexpected error: {exc}",
            422,
        )

    # ── Step 5: Build and return the response ─────────────────────────────────

    # The top-level response always contains the four required fields.
    # "detail" carries the full specialist report so callers that need
    # sub-scores, matched signals, or per-category breakdowns can access them.
    response = {
        "input_type": input_type,
        "confidence": confidence,

        "risk_score": result.get("risk_score"),
        "risk_label": result.get("risk_label"),
        "reasoning": result.get("reasoning"),

        "threat_type": result.get("threat_type"),
        "attack_explanation": result.get("attack_explanation"),
        "mitigation": result.get("mitigation"),

        "detail": result,
    }

    return jsonify(response), 200

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4B — POST /upload — file-based analysis endpoint
# ─────────────────────────────────────────────────────────────────────────────

# The set of file extensions this endpoint will accept.
# Stored as a module-level constant so it's easy to extend (e.g. add ".eml")
# without touching the route function body.
ALLOWED_EXTENSIONS = {".txt", ".log"}
# A Python set — membership tests (`ext in ALLOWED_EXTENSIONS`) are O(1).

# Hard cap on uploaded file size: 1 MB.
# Log files and emails are text; anything larger is almost certainly an
# accident or an abuse attempt.  Flask's own MAX_CONTENT_LENGTH config key
# enforces this at the WSGI layer (before the view runs), but we also check
# manually inside the view for a precise JSON error message.
MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MB expressed as a byte count.


@app.route("/upload", methods=["POST"])
def upload():
    """
    Accepts a single .txt or .log file, reads its contents, runs the full
    agent pipeline, and returns the same JSON structure as POST /analyze.

    Request:
        Content-Type: multipart/form-data
        Form field  : "file" — the uploaded file.

    Success response (HTTP 200) — identical shape to POST /analyze:
        {
            "input_type":  str,
            "confidence":  float,
            "risk_score":  float | null,
            "risk_label":  str   | null,
            "reasoning":   str,
            "detail":      dict,
            "filename":    str    ← extra field: the original filename
        }

    Error responses (same envelope as _error()):
        400 — no file in request, wrong extension, empty file, file too large,
              unreadable encoding, or agent validation failure.
        422 — router or agent raised an unexpected runtime error.

    How it reuses /analyze logic:
        After reading and validating the file, the view calls route_input()
        and AGENT_DISPATCH in exactly the same way analyze() does — the only
        difference is where `raw_input` comes from (file bytes vs JSON body).
    """

    # ── Step 1: Check a file was actually attached ────────────────────────────

    if "file" not in request.files:
        # request.files is a MultiDict populated from the multipart form body.
        # If "file" is absent the caller sent either no body or a JSON body
        # by mistake — give them a precise error.
        return _error(
            'No file attached. Send a multipart/form-data POST with a '
            '"file" field. Example: curl -F "file=@input.log" /upload',
            400,
        )

    uploaded_file = request.files["file"]
    # request.files["file"] returns a Werkzeug FileStorage object.
    # FileStorage wraps the uploaded stream and exposes .filename, .read(), etc.

    # ── Step 2: Validate the filename is non-empty ────────────────────────────

    if uploaded_file.filename == "":
        # An empty filename means the <input type="file"> field was present
        # in the form but the user didn't select a file before submitting.
        return _error("No file selected — filename is empty.", 400)

    # ── Step 3: Validate the file extension ───────────────────────────────────

    # os.path.splitext splits "access.log" → ("access", ".log").
    # [1] takes the extension part; .lower() normalises ".LOG" → ".log".
    # We import os at the top of the file — no new import needed.
    import os                                    # already in stdlib; no cost
    _, ext = os.path.splitext(uploaded_file.filename.lower())
    # The underscore (_) discards the base name — we only care about the extension.

    if ext not in ALLOWED_EXTENSIONS:
        return _error(
            f"Unsupported file type '{ext}'. "
            f"Allowed extensions: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
            400,
        )

    # ── Step 4: Read the file bytes ───────────────────────────────────────────

    raw_bytes = uploaded_file.read()
    # .read() consumes the entire upload stream into a bytes object.
    # After this call the stream is exhausted — seeking back is not needed
    # because we won't read it again.

    # ── Step 5: Enforce the size limit ────────────────────────────────────────

    if len(raw_bytes) == 0:
        # An empty file is not useful and would cause agents to raise ValueError.
        return _error("Uploaded file is empty.", 400)

    if len(raw_bytes) > MAX_FILE_BYTES:
        # Report the actual size so the caller knows by how much they exceeded.
        actual_kb = len(raw_bytes) // 1024
        return _error(
            f"File is too large ({actual_kb} KB). "
            f"Maximum allowed size is {MAX_FILE_BYTES // 1024} KB.",
            400,
        )

    # ── Step 6: Decode bytes → str ────────────────────────────────────────────

    try:
        raw_input = raw_bytes.decode("utf-8")
        # decode("utf-8") converts bytes to a Python str.
        # Most modern log files and emails are UTF-8.
    except UnicodeDecodeError:
        try:
            raw_input = raw_bytes.decode("latin-1")
            # latin-1 (ISO-8859-1) is a fallback for older Windows log files
            # and legacy email formats.  It maps every byte 0x00–0xFF to a
            # code point, so it never raises UnicodeDecodeError — any byte
            # sequence is valid latin-1.
        except UnicodeDecodeError:
            # Practically unreachable because latin-1 accepts all bytes,
            # but included for completeness and defensive correctness.
            return _error(
                "File could not be decoded as UTF-8 or Latin-1. "
                "Ensure the file is plain text.",
                400,
            )

    raw_input = raw_input.strip()
    # .strip() removes leading/trailing whitespace and stray BOM characters
    # (byte-order marks that some Windows editors prepend to UTF-8 files).

    if not raw_input:
        # The file contained only whitespace — nothing for agents to analyse.
        return _error(
            "File contains no analysable content (whitespace only).",
            400,
        )

    # ── Step 7: Route — identical to analyze() Steps 2–5 ─────────────────────
    # From this point on the logic is character-for-character the same as the
    # analyze() view.  We don't extract it into a shared helper to keep both
    # routes independently readable, but if a third route needs the same
    # pipeline it would be worth extracting _run_pipeline(raw_input).

    try:
        route = route_input(raw_input)
        # route_input() classifies the text and returns:
        #   { "input_type": str, "confidence": float, "reasoning": str }
    except ValueError as exc:
        return _error(f"Router validation error: {exc}", 400)
    except RuntimeError as exc:
        return _error(f"Router error: {exc}", 422)

    input_type = route["input_type"]   # "email" | "url" | "log" | "unknown"
    confidence = route["confidence"]   # float 0.0–1.0

    # ── Step 8: Handle "unknown" classification ───────────────────────────────

    if input_type == "unknown":
        return jsonify({
            "input_type": "unknown",
            "confidence": confidence,
            "risk_score": None,      # JSON null — no specialist ran.
            "risk_label": None,
            "reasoning":  route.get("reasoning", "Input could not be classified."),
            "detail":     {},
            "filename":   uploaded_file.filename,
            # filename is included in every response from this endpoint so
            # callers can correlate results back to the source file, especially
            # useful when processing multiple uploads in a loop.
        }), 200

    # ── Step 9: Dispatch to the specialist agent ──────────────────────────────

    agent_fn = AGENT_DISPATCH.get(input_type)
    # Returns None for any type not yet registered in AGENT_DISPATCH.

    if agent_fn is None:
        return _error(
            f"No specialist agent registered for input type '{input_type}'. "
            f"Add it to AGENT_DISPATCH in app.py.",
            422,
        )

    try:
        result = agent_fn(raw_input)
        try:
            gemini_result = analyze_security_findings({
                "input_type": input_type,
                "risk_score": result["risk_score"],
                "risk_label": result["risk_label"],
                "signals": result["signals"],
                "raw_input": raw_input,
            })

            result.update(gemini_result)

        except Exception as exc:
            print(f"Gemini Error: {exc}")

            result["threat_type"] = "Unknown"
            result["attack_explanation"] = "Gemini analysis unavailable."
            result["mitigation"] = "Review manually."
        # agent_fn is one of: analyse_email, analyse_url, analyse_log.
        # All three accept a plain string and return the same report dict shape.
    except ValueError as exc:
        return _error(f"{input_type} agent validation error: {exc}", 400)
    except Exception as exc:
        return _error(
            f"{input_type} agent raised an unexpected error: {exc}",
            422,
        )

    # ── Step 10: Build and return the response ────────────────────────────────

    response = {
        "input_type": input_type,
        "confidence": confidence,
        "risk_score": result.get("risk_score"),
        "risk_label": result.get("risk_label"),
        "reasoning":  result.get("reasoning"),
        "detail":     result,
        # ↑ Same six keys as /analyze — callers can treat both responses
        #   identically if they don't care about the filename.
        "filename":   uploaded_file.filename,
        "threat_type": result.get("threat_type"),
        "attack_explanation": result.get("attack_explanation"),
        "mitigation": result.get("mitigation"),
        # ↑ The one extra field vs /analyze.  The original filename is
        #   preserved verbatim from the upload — not sanitised — because
        #   it is only echoed back for correlation, never used as a path.
    }

    return jsonify(response), 200

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — Global error handlers
# ─────────────────────────────────────────────────────────────────────────────
# Flask's default error handlers return HTML pages.  These handlers intercept
# the four most common HTTP errors and return JSON instead, keeping the API
# contract consistent even for Flask-level errors.

@app.errorhandler(404)
def not_found(exc):
    """
    Handles requests to routes that don't exist.
    Returns JSON instead of Flask's default HTML 404 page.
    """
    return _error(
        f"Endpoint not found.  Available: GET /, POST /analyze",
        404,
    )


@app.errorhandler(405)
def method_not_allowed(exc):
    """
    Handles wrong HTTP methods (e.g. GET /analyze instead of POST /analyze).
    Returns JSON instead of Flask's default HTML 405 page.
    """
    return _error(
        f"Method not allowed.  "
        f"Check: GET / and POST /analyze are the only supported routes.",
        405,
    )


@app.errorhandler(500)
def internal_error(exc):
    """
    Catches any unhandled exception that Flask would normally turn into
    an HTML 500 page.  Should never fire in normal operation because
    the analyze() view catches all agent exceptions explicitly.
    """
    return _error(
        "Internal server error.  Check server logs for details.",
        500,
    )


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 — Entry point
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # debug=True enables:
    #   - The Werkzeug interactive debugger in the browser on errors.
    #   - Auto-reload when any .py file in the project is changed.
    # IMPORTANT: debug=True is only safe for local development.
    #   For any other environment, run with a production WSGI server
    #   (gunicorn, waitress) and set debug=False.
    #
    # host="0.0.0.0" makes the server reachable from other machines
    # on the local network (e.g. from Postman on a different device).
    # Use host="127.0.0.1" to restrict access to localhost only.
    #
    # port=5000 is Flask's default; change it if 5000 is already in use.
    app.run(debug=True, host="0.0.0.0", port=5000)