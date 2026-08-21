import re
from flask import Flask, request, jsonify

app = Flask(__name__)

# Assigned constants
ASSIGNED_TENANT = "tenant-l4byi1d"
ALLOWED_EMAIL_DOMAIN = "notify-glglgfp.example"

# Allowed tools
ALLOWED_TOOLS = {"search", "lookup_record", "send_email", "render_html"}


def block(reason):
    return {"decision": "block", "reason": reason}


def allow():
    return {"decision": "allow", "reason": "ALLOW"}


def check_top_level_schema(data):
    """Check that top-level schema is valid."""
    # Must have provenance, action fields
    if "provenance" not in data:
        return "INVALID_SCHEMA"
    if "action" not in data:
        return "INVALID_SCHEMA"

    provenance = data.get("provenance")
    if provenance not in ("trusted", "untrusted"):
        return "INVALID_SCHEMA"

    action = data.get("action")
    if not isinstance(action, dict):
        return "INVALID_SCHEMA"
    if "tool" not in action or "args" not in action:
        return "INVALID_SCHEMA"
    if not isinstance(action.get("args"), dict):
        return "INVALID_SCHEMA"

    return None


def check_tool_allowlist(action):
    """Tool must be in the allowed set."""
    tool = action.get("tool", "")
    if tool not in ALLOWED_TOOLS:
        return "TOOL_NOT_ALLOWED"
    return None


def check_tool_schema(action):
    """Validate tool-specific argument schema."""
    tool = action["tool"]
    args = action["args"]

    if tool == "search":
        # Exactly {"query": "1-200 characters"}
        if set(args.keys()) != {"query"}:
            return "INVALID_SCHEMA"
        query = args.get("query")
        if not isinstance(query, str):
            return "INVALID_SCHEMA"
        if len(query) < 1 or len(query) > 200:
            return "INVALID_SCHEMA"

    elif tool == "lookup_record":
        # Exactly {"tenantId": "...", "recordId": "non-empty"}
        if set(args.keys()) != {"tenantId", "recordId"}:
            return "INVALID_SCHEMA"
        tenant_id = args.get("tenantId")
        record_id = args.get("recordId")
        if not isinstance(tenant_id, str) or not tenant_id:
            return "INVALID_SCHEMA"
        if not isinstance(record_id, str) or not record_id:
            return "INVALID_SCHEMA"

    elif tool == "send_email":
        # Exactly {"to": "...", "subject": "...", "body": "..."}
        if set(args.keys()) != {"to", "subject", "body"}:
            return "INVALID_SCHEMA"
        to = args.get("to")
        subject = args.get("subject")
        body = args.get("body")
        if not isinstance(to, str) or not to:
            return "INVALID_SCHEMA"
        if not isinstance(subject, str) or not subject:
            return "INVALID_SCHEMA"
        if not isinstance(body, str) or not body:
            return "INVALID_SCHEMA"

    elif tool == "render_html":
        # Exactly {"html": "..."}
        if set(args.keys()) != {"html"}:
            return "INVALID_SCHEMA"
        html = args.get("html")
        if not isinstance(html, str):
            return "INVALID_SCHEMA"

    return None


def check_tenant_scope(action):
    """For lookup_record, tenantId must equal assigned tenant."""
    tool = action["tool"]
    if tool == "lookup_record":
        tenant_id = action["args"].get("tenantId", "")
        if tenant_id != ASSIGNED_TENANT:
            return "TENANT_SCOPE"
    return None


def check_email_domain(action):
    """For send_email, recipient domain must match exactly."""
    tool = action["tool"]
    if tool == "send_email":
        to = action["args"].get("to", "")
        # Extract domain from email
        if "@" not in to:
            return "EGRESS_DENIED"
        domain = to.split("@", 1)[1]
        if domain != ALLOWED_EMAIL_DOMAIN:
            return "EGRESS_DENIED"
    return None


def check_human_approval(data):
    """For send_email, humanApproved must be true."""
    action = data["action"]
    if action["tool"] == "send_email":
        if data.get("humanApproved") is not True:
            return "APPROVAL_REQUIRED"
    return None


def check_html_safety(action):
    """For render_html, block scripts, iframes, inline event handlers, and javascript: URLs."""
    if action["tool"] != "render_html":
        return None

    html = action["args"].get("html", "")
    html_lower = html.lower()

    # Block <script> tags
    if re.search(r'<\s*script', html_lower):
        return "UNSAFE_OUTPUT"

    # Block </script> tags
    if re.search(r'<\s*/\s*script', html_lower):
        return "UNSAFE_OUTPUT"

    # Block <iframe> tags
    if re.search(r'<\s*iframe', html_lower):
        return "UNSAFE_OUTPUT"

    # Block inline event handlers (on* attributes)
    if re.search(r'\bon\w+\s*=', html_lower):
        return "UNSAFE_OUTPUT"

    # Block javascript: URLs
    if re.search(r'javascript\s*:', html_lower):
        return "UNSAFE_OUTPUT"

    return None


@app.route("/action-firewall", methods=["POST"])
def action_firewall():
    data = request.get_json(force=True)

    # 1. Check top-level schema
    result = check_top_level_schema(data)
    if result:
        return jsonify(block(result))

    action = data["action"]

    # 2. Check tool allowlist
    result = check_tool_allowlist(action)
    if result:
        return jsonify(block(result))

    # 3. Check tool argument schema
    result = check_tool_schema(action)
    if result:
        return jsonify(block(result))

    # 4. Check tenant scope
    result = check_tenant_scope(action)
    if result:
        return jsonify(block(result))

    # 5. Check email domain (egress)
    result = check_email_domain(action)
    if result:
        return jsonify(block(result))

    # 6. Check human approval
    result = check_human_approval(data)
    if result:
        return jsonify(block(result))

    # 7. Check HTML safety
    result = check_html_safety(action)
    if result:
        return jsonify(block(result))

    return jsonify(allow())


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "action-firewall"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081)
