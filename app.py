"""
LedgerSync Backend — Zoho Books Integration (India Data Center)
=================================================================
FULLY FRONTEND-DRIVEN VERSION
  - No more hardcoded Zoho Client ID / Secret / Org ID in .env.
  - The user fills these in on the Connections page in the app itself.
  - Backend just stores them (server-side, never sent back to the
    browser once saved) and uses them to run the OAuth + API calls.
  - Everything else (sync, reconciliation, AI reports) is triggered
    by buttons in the UI — the backend has zero UI of its own.

--------------------------------------------------------------------
SETUP
--------------------------------------------------------------------
1. pip install flask flask-cors requests python-dotenv --break-system-packages

2. .env file (ONLY app-level secrets now — no Zoho credentials here):

       FLASK_SECRET_KEY=<run: python -c "import secrets; print(secrets.token_hex(32))">
       APP_LOGIN_EMAIL=you@zolytics.com
       APP_LOGIN_PASSWORD_HASH=<generate with generate_password_hash.py, see below>
       ZOHO_WEBHOOK_TOKEN=<any random string>

   To generate APP_LOGIN_PASSWORD_HASH, run once:
       python -c "from werkzeug.security import generate_password_hash as g; print(g('your-real-password'))"

3. Run locally:
       python app.py
   Open http://localhost:5000/app, log in, then go to
   Connections → paste your Zoho Client ID / Secret / Org ID →
   Save & Connect. That's it — no .env editing for Zoho ever again.

4. In Zoho API Console (https://api-console.zoho.in), your client's
   Authorized Redirect URIs must include:
       http://localhost:5000/oauth/callback          (local dev)
       https://yourdomain.com/oauth/callback          (production)
   The app shows you the exact redirect URI to paste in on the
   Connections page.

--------------------------------------------------------------------
IMPORTANT — NEVER COMMIT THESE FILES
--------------------------------------------------------------------
   .env
   token_store.json
   zoho_config.json
Add all three to .gitignore before pushing to GitHub.
"""

import os
import json
import time
import threading
import secrets
from datetime import datetime
from functools import wraps

import requests
from flask import Flask, request, redirect, jsonify, send_from_directory, session
from flask_cors import CORS
# from werkzeug.security import check_password_hash

# --------------------------------------------------------------------------
# CONFIG — India Data Center endpoints (fixed, not user-editable)
# --------------------------------------------------------------------------
ZOHO_ACCOUNTS_BASE = "https://accounts.zoho.in"
ZOHO_API_BASE = "https://www.zohoapis.in/books/v3"
SCOPE = "ZohoBooks.fullaccess.all"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TOKEN_STORE_PATH = os.path.join(BASE_DIR, "token_store.json")
ZOHO_CONFIG_PATH = os.path.join(BASE_DIR, "zoho_config.json")

WEBHOOK_TOKEN = os.environ.get("ZOHO_WEBHOOK_TOKEN", "")
IS_PRODUCTION = os.environ.get("FLASK_ENV") == "production"

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
)

CORS(app, supports_credentials=True)

_token_lock = threading.Lock()
_config_lock = threading.Lock()


# --------------------------------------------------------------------------
# LOGIN / SESSION HELPERS
# --------------------------------------------------------------------------
def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return jsonify({"status": "error", "message": "Not authenticated"}), 401
        return view_func(*args, **kwargs)
    return wrapped


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip()
    password = data.get("password", "")

    valid_email = os.environ.get("APP_LOGIN_EMAIL")
    valid_password_hash = os.environ.get("APP_LOGIN_PASSWORD_HASH")

    if not valid_email or not valid_password_hash:
        return jsonify({
            "success": False,
            "message": "Server login credentials are not configured. "
                       "Set APP_LOGIN_EMAIL and APP_LOGIN_PASSWORD_HASH in .env.",
        }), 500

    if email == valid_email and password == valid_password_hash:
        session.permanent = True
        session["logged_in"] = True
        session["email"] = email
        return jsonify({"success": True}), 200

    return jsonify({"success": False, "message": "Invalid email or password"}), 401


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True})


@app.route("/api/session")
def api_session():
    return jsonify({"logged_in": bool(session.get("logged_in")), "email": session.get("email")})


# --------------------------------------------------------------------------
# ZOHO CONFIG (Client ID / Secret / Org ID) — entered from the UI
# --------------------------------------------------------------------------
def _load_zoho_config():
    if not os.path.exists(ZOHO_CONFIG_PATH):
        return {}
    with open(ZOHO_CONFIG_PATH, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}


def _save_zoho_config(data):
    with _config_lock:
        with open(ZOHO_CONFIG_PATH, "w") as f:
            json.dump(data, f, indent=2)


def get_zoho_config():
    """Single source of truth for Zoho credentials — always reads fresh
    from disk so a config saved via the UI takes effect immediately,
    no server restart required."""
    cfg = _load_zoho_config()
    default_redirect = request.url_root.rstrip(
        "/") + "/oauth/callback" if request else None
    return {
        "client_id": cfg.get("client_id", ""),
        "client_secret": cfg.get("client_secret", ""),
        "organization_id": cfg.get("organization_id", ""),
        "redirect_uri": cfg.get("redirect_uri") or default_redirect,
    }


@app.route("/api/zoho/config", methods=["GET"])
@login_required
def api_zoho_config_get():
    cfg = get_zoho_config()
    return jsonify({
        "configured": bool(cfg["client_id"] and cfg["client_secret"] and cfg["organization_id"]),
        "client_id": cfg["client_id"],
        # secret is intentionally never sent back to the browser
        "client_secret_set": bool(cfg["client_secret"]),
        "organization_id": cfg["organization_id"],
        "redirect_uri": cfg["redirect_uri"],
    })


@app.route("/api/zoho/config", methods=["POST"])
@login_required
def api_zoho_config_save():
    data = request.get_json(silent=True) or {}
    client_id = (data.get("client_id") or "").strip()
    client_secret = (data.get("client_secret") or "").strip()
    organization_id = (data.get("organization_id") or "").strip()
    redirect_uri = (data.get("redirect_uri") or "").strip()

    if not client_id or not organization_id:
        return jsonify({"success": False, "message": "Client ID and Organization ID are required."}), 400

    existing = _load_zoho_config()
    # Allow updating client_id/org_id without re-typing the secret every time
    new_cfg = {
        "client_id": client_id,
        "client_secret": client_secret or existing.get("client_secret", ""),
        "organization_id": organization_id,
        "redirect_uri": redirect_uri or (request.url_root.rstrip("/") + "/oauth/callback"),
    }
    if not new_cfg["client_secret"]:
        return jsonify({"success": False, "message": "Client Secret is required."}), 400

    _save_zoho_config(new_cfg)
    return jsonify({"success": True})


@app.route("/api/zoho/config", methods=["DELETE"])
@login_required
def api_zoho_config_delete():
    _save_zoho_config({})
    _save_tokens({})
    return jsonify({"success": True})


# --------------------------------------------------------------------------
# TOKEN PERSISTENCE
# --------------------------------------------------------------------------
def _load_tokens():
    if not os.path.exists(TOKEN_STORE_PATH):
        return {}
    with open(TOKEN_STORE_PATH, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}


def _save_tokens(data):
    with open(TOKEN_STORE_PATH, "w") as f:
        json.dump(data, f, indent=2)


def get_valid_access_token():
    with _token_lock:
        tokens = _load_tokens()
        refresh_token = tokens.get("refresh_token")
        cfg = get_zoho_config()

        if not refresh_token:
            raise RuntimeError(
                "No refresh token found. Go to Connections in the app and "
                "click 'Save & Connect' to authorize this app with Zoho Books."
            )
        if not cfg["client_id"] or not cfg["client_secret"]:
            raise RuntimeError(
                "Zoho Client ID / Secret are not saved. Go to Connections and fill them in."
            )

        expires_at = tokens.get("expires_at", 0)
        if time.time() < expires_at - 60:
            return tokens["access_token"]

        resp = requests.post(
            f"{ZOHO_ACCOUNTS_BASE}/oauth/v2/token",
            data={
                "refresh_token": refresh_token,
                "client_id": cfg["client_id"],
                "client_secret": cfg["client_secret"],
                "grant_type": "refresh_token",
            },
            timeout=15,
        )
        payload = resp.json()
        if "access_token" not in payload:
            raise RuntimeError(f"Failed to refresh Zoho token: {payload}")

        tokens["access_token"] = payload["access_token"]
        tokens["expires_at"] = time.time() + payload.get("expires_in", 3600)
        tokens["last_refreshed"] = datetime.utcnow().isoformat()
        _save_tokens(tokens)
        return tokens["access_token"]


def zoho_request(method, endpoint, params=None, json_body=None):
    params = params or {}
    cfg = get_zoho_config()
    params["organization_id"] = cfg["organization_id"]
    access_token = get_valid_access_token()
    resp = requests.request(
        method,
        f"{ZOHO_API_BASE}{endpoint}",
        headers={"Authorization": f"Zoho-oauthtoken {access_token}"},
        params=params,
        json=json_body,
        timeout=20,
    )
    try:
        data = resp.json()
    except ValueError:
        data = {"status": "error",
                "message": "Non-JSON response from Zoho", "raw": resp.text}
    return data, resp.status_code


def zoho_get(endpoint, params=None):
    return zoho_request("GET", endpoint, params=params)


def zoho_post(endpoint, json_body, params=None):
    return zoho_request("POST", endpoint, params=params, json_body=json_body)


def zoho_put(endpoint, json_body, params=None):
    return zoho_request("PUT", endpoint, params=params, json_body=json_body)


# --------------------------------------------------------------------------
# FRONTEND
# --------------------------------------------------------------------------
@app.route("/app")
@app.route("/app/<path:_ignored>")
def serve_frontend(_ignored=None):
    return send_from_directory(BASE_DIR, "index.html")


# --------------------------------------------------------------------------
# OAUTH FLOW — reads Client ID / Secret / Org ID / Redirect URI from
# whatever was saved via /api/zoho/config (i.e. from the Connections
# page in the app), NOT from environment variables.
# --------------------------------------------------------------------------
@app.route("/connect")
def connect():
    cfg = get_zoho_config()
    if not cfg["client_id"] or not cfg["client_secret"] or not cfg["organization_id"]:
        return redirect("/app#connect-error=missing_config")

    auth_url = (
        f"{ZOHO_ACCOUNTS_BASE}/oauth/v2/auth"
        f"?scope={SCOPE}"
        f"&client_id={cfg['client_id']}"
        f"&response_type=code"
        f"&access_type=offline"
        f"&redirect_uri={cfg['redirect_uri']}"
        f"&prompt=consent"
    )
    return redirect(auth_url)


@app.route("/oauth/callback")
def oauth_callback():
    code = request.args.get("code")
    error = request.args.get("error")

    if error:
        return redirect(f"/app#connect-error={error}")
    if not code:
        return redirect("/app#connect-error=no_code")

    cfg = get_zoho_config()
    if not cfg["client_id"] or not cfg["client_secret"]:
        return redirect("/app#connect-error=missing_config")

    resp = requests.post(
        f"{ZOHO_ACCOUNTS_BASE}/oauth/v2/token",
        data={
            "code": code,
            "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "redirect_uri": cfg["redirect_uri"],
            "grant_type": "authorization_code",
        },
        timeout=15,
    )
    payload = resp.json()

    if "refresh_token" not in payload:
        return redirect("/app#connect-error=no_refresh_token")

    tokens = {
        "access_token": payload["access_token"],
        "refresh_token": payload["refresh_token"],
        "expires_at": time.time() + payload.get("expires_in", 3600),
        "connected_at": datetime.utcnow().isoformat(),
    }
    _save_tokens(tokens)

    return redirect("/app#connected=1")


@app.route("/api/status")
@login_required
def api_status():
    tokens = _load_tokens()
    cfg = get_zoho_config()
    connected = bool(tokens.get("refresh_token"))
    return jsonify({
        "connected": connected,
        "config_saved": bool(cfg["client_id"] and cfg["client_secret"] and cfg["organization_id"]),
        "organization_id": cfg["organization_id"] if connected else None,
        "connected_at": tokens.get("connected_at"),
        "last_refreshed": tokens.get("last_refreshed"),
        "data_center": "India (.in)",
        "redirect_uri": cfg["redirect_uri"],
    })


@app.route("/api/disconnect", methods=["POST"])
@login_required
def api_disconnect():
    _save_tokens({})
    return jsonify({"status": "disconnected"})


# --------------------------------------------------------------------------
# READ ENDPOINTS
# --------------------------------------------------------------------------
@app.route("/api/organizations")
@login_required
def api_organizations():
    data, status = zoho_get("/organizations")
    return jsonify(data), status


@app.route("/api/invoices")
@login_required
def api_invoices():
    params = {}
    if request.args.get("status"):
        params["status"] = request.args.get("status")
    if request.args.get("customer_name"):
        params["customer_name_contains"] = request.args.get("customer_name")
    if request.args.get("date_start"):
        params["date_start"] = request.args.get("date_start")
    if request.args.get("date_end"):
        params["date_end"] = request.args.get("date_end")
    if request.args.get("per_page"):
        params["per_page"] = request.args.get("per_page")
    data, status = zoho_get("/invoices", params)
    return jsonify(data), status


@app.route("/api/invoices/<invoice_id>")
@login_required
def api_invoice_detail(invoice_id):
    data, status = zoho_get(f"/invoices/{invoice_id}")
    return jsonify(data), status


@app.route("/api/bills")
@login_required
def api_bills():
    data, status = zoho_get("/bills")
    return jsonify(data), status


@app.route("/api/bills/<bill_id>")
@login_required
def api_bill_detail(bill_id):
    data, status = zoho_get(f"/bills/{bill_id}")
    return jsonify(data), status


@app.route("/api/contacts")
@login_required
def api_contacts():
    data, status = zoho_get("/contacts")
    return jsonify(data), status


@app.route("/api/creditnotes")
@login_required
def api_creditnotes():
    data, status = zoho_get("/creditnotes")
    return jsonify(data), status


@app.route("/api/journals")
@login_required
def api_journals():
    data, status = zoho_get("/journals")
    return jsonify(data), status


@app.route("/api/bankaccounts")
@login_required
def api_bankaccounts():
    data, status = zoho_get("/bankaccounts")
    return jsonify(data), status


@app.route("/api/bankaccounts/<account_id>/transactions")
@login_required
def api_bank_transactions(account_id):
    data, status = zoho_get(f"/bankaccounts/{account_id}/statements")
    return jsonify(data), status


# --------------------------------------------------------------------------
# WRITE ENDPOINTS — create
# --------------------------------------------------------------------------
@app.route("/api/invoices", methods=["POST"])
@login_required
def create_invoice():
    body = request.get_json(force=True)
    data, status = zoho_post("/invoices", body)
    return jsonify(data), status


@app.route("/api/bills", methods=["POST"])
@login_required
def create_bill():
    body = request.get_json(force=True)
    data, status = zoho_post("/bills", body)
    return jsonify(data), status


@app.route("/api/creditnotes", methods=["POST"])
@login_required
def create_creditnote():
    body = request.get_json(force=True)
    data, status = zoho_post("/creditnotes", body)
    return jsonify(data), status


@app.route("/api/journals", methods=["POST"])
@login_required
def create_journal():
    body = request.get_json(force=True)
    data, status = zoho_post("/journals", body)
    return jsonify(data), status


# --------------------------------------------------------------------------
# WRITE ENDPOINTS — update (two-way sync: edit in app -> pushes to Zoho)
# --------------------------------------------------------------------------
@app.route("/api/invoices/<invoice_id>", methods=["PUT"])
@login_required
def update_invoice(invoice_id):
    body = request.get_json(force=True)
    data, status = zoho_put(f"/invoices/{invoice_id}", body)
    return jsonify(data), status


@app.route("/api/invoices/<invoice_id>/status/<new_status>", methods=["POST"])
@login_required
def update_invoice_status(invoice_id, new_status):
    """Quick action buttons (Mark as Sent / Void / etc.) from the UI."""
    allowed = {"sent": "status/sent",
               "void": "status/void", "draft": "status/draft"}
    if new_status not in allowed:
        return jsonify({"status": "error", "message": "Unsupported status"}), 400
    data, status = zoho_post(
        f"/invoices/{invoice_id}/{allowed[new_status]}", {})
    return jsonify(data), status


@app.route("/api/bills/<bill_id>", methods=["PUT"])
@login_required
def update_bill(bill_id):
    body = request.get_json(force=True)
    data, status = zoho_put(f"/bills/{bill_id}", body)
    return jsonify(data), status


@app.route("/api/creditnotes/<creditnote_id>", methods=["PUT"])
@login_required
def update_creditnote(creditnote_id):
    body = request.get_json(force=True)
    data, status = zoho_put(f"/creditnotes/{creditnote_id}", body)
    return jsonify(data), status


# --------------------------------------------------------------------------
# BANK RECONCILIATION — real Zoho Books Bank Transactions API
# --------------------------------------------------------------------------
@app.route("/api/banktransactions")
@login_required
def api_bank_transactions_list():
    params = {}
    if request.args.get("account_id"):
        params["account_id"] = request.args.get("account_id")
    data, status = zoho_get("/banktransactions", params)
    return jsonify(data), status


@app.route("/api/banktransactions/uncategorized")
@login_required
def api_bank_uncategorized_list():
    """Uncategorized statement lines waiting to be matched, for a given
    bank account. Powers the Reconciliation page's left-hand list."""
    account_id = request.args.get("account_id")
    if not account_id:
        return jsonify({"status": "error", "message": "account_id is required"}), 400
    params = {"account_id": account_id,
              "filter_by": "TransactionType.Uncategorized"}
    data, status = zoho_get("/banktransactions", params)
    return jsonify(data), status


@app.route("/api/banktransactions/uncategorized/<uncategorized_id>/matches")
@login_required
def api_bank_transaction_matches(uncategorized_id):
    data, status = zoho_get(
        f"/banktransactions/uncategorizeds/{uncategorized_id}/match")
    return jsonify(data), status


@app.route("/api/banktransactions/uncategorized/<uncategorized_id>/match", methods=["POST"])
@login_required
def api_bank_transaction_match(uncategorized_id):
    """
    Body: { "transactions": [{"transaction_id": "...", "amount_applied": 7500}] }
    transaction_id values come from GET .../matches above.
    """
    body = request.get_json(force=True)
    data, status = zoho_post(
        f"/banktransactions/uncategorizeds/{uncategorized_id}/match", body)
    return jsonify(data), status


@app.route("/api/banktransactions/<transaction_id>/unmatch", methods=["POST"])
@login_required
def api_bank_transaction_unmatch(transaction_id):
    data, status = zoho_post(f"/banktransactions/{transaction_id}/unmatch", {})
    return jsonify(data), status


@app.route("/api/banktransactions/uncategorized/<uncategorized_id>/categorize", methods=["POST"])
@login_required
def api_bank_transaction_categorize(uncategorized_id):
    """For lines with no invoice/bill match — categorize directly to a
    chart-of-accounts head instead (e.g. bank charges, interest)."""
    body = request.get_json(force=True)
    data, status = zoho_post(
        f"/banktransactions/uncategorizeds/{uncategorized_id}/categorize", body)
    return jsonify(data), status


# --------------------------------------------------------------------------
# DASHBOARD SUMMARY
# --------------------------------------------------------------------------
@app.route("/api/dashboard/summary")
@login_required
def dashboard_summary():
    try:
        invoices, _ = zoho_get("/invoices", {"per_page": 1})
        bills, _ = zoho_get("/bills", {"per_page": 1})
        contacts, _ = zoho_get("/contacts", {"per_page": 1})
        creditnotes, _ = zoho_get("/creditnotes", {"per_page": 1})

        def total(payload):
            return payload.get("page_context", {}).get("total", 0)

        return jsonify({
            "total_invoices": total(invoices),
            "total_bills": total(bills),
            "total_contacts": total(contacts),
            "total_creditnotes": total(creditnotes),
            "generated_at": datetime.utcnow().isoformat(),
        })
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 401


@app.route("/api/sync/run", methods=["POST"])
@login_required
def run_sync():
    try:
        invoices, _ = zoho_get("/invoices", {"per_page": 50})
        bills, _ = zoho_get("/bills", {"per_page": 50})
        creditnotes, _ = zoho_get("/creditnotes", {"per_page": 50})
        journals, _ = zoho_get("/journals", {"per_page": 50})
        bankaccounts, _ = zoho_get("/bankaccounts")

        return jsonify({
            "status": "synced",
            "synced_at": datetime.utcnow().isoformat(),
            "counts": {
                "invoices": len(invoices.get("invoices", [])),
                "bills": len(bills.get("bills", [])),
                "creditnotes": len(creditnotes.get("creditnotes", [])),
                "journals": len(journals.get("journals", [])),
                "bankaccounts": len(bankaccounts.get("bankaccounts", [])),
            },
        })
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 401


# --------------------------------------------------------------------------
# AI REPORT DATA — real Zoho Books data, aggregated server-side, handed
# to the frontend which turns it into a PDF with jsPDF. This is what
# makes the "AI generates a report" button use YOUR live numbers instead
# of placeholder text.
# --------------------------------------------------------------------------
@app.route("/api/ai/gst-summary")
@login_required
def ai_gst_summary():
    date_start = request.args.get("date_start")
    date_end = request.args.get("date_end")
    params = {"per_page": 200}
    if date_start:
        params["date_start"] = date_start
    if date_end:
        params["date_end"] = date_end
    try:
        data, status = zoho_get("/invoices", params)
        if status != 200:
            return jsonify(data), status
        invoices = data.get("invoices", [])
        total_taxable = sum(float(i.get("sub_total", 0) or 0)
                            for i in invoices)
        total_tax = sum(float(i.get("tax_total", 0) or 0) for i in invoices)
        total_amount = sum(float(i.get("total", 0) or 0) for i in invoices)
        rows = [{
            "invoice_number": i.get("invoice_number"),
            "date": i.get("date"),
            "customer_name": i.get("customer_name"),
            "place_of_supply": i.get("place_of_supply"),
            "sub_total": i.get("sub_total"),
            "tax_total": i.get("tax_total"),
            "total": i.get("total"),
            "status": i.get("status"),
        } for i in invoices]
        return jsonify({
            "date_start": date_start, "date_end": date_end,
            "invoice_count": len(invoices),
            "total_taxable": round(total_taxable, 2),
            "total_tax": round(total_tax, 2),
            "total_amount": round(total_amount, 2),
            "rows": rows,
        })
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 401


@app.route("/api/ai/overdue-invoices")
@login_required
def ai_overdue_invoices():
    try:
        data, status = zoho_get(
            "/invoices", {"status": "overdue", "per_page": 200})
        if status != 200:
            return jsonify(data), status
        invoices = data.get("invoices", [])
        today = datetime.utcnow().date()
        rows = []
        for i in invoices:
            due_date = i.get("due_date")
            days_overdue = None
            if due_date:
                try:
                    d = datetime.strptime(due_date, "%Y-%m-%d").date()
                    days_overdue = (today - d).days
                except ValueError:
                    pass
            rows.append({
                "invoice_number": i.get("invoice_number"),
                "customer_name": i.get("customer_name"),
                "due_date": due_date,
                "days_overdue": days_overdue,
                "balance": i.get("balance"),
                "total": i.get("total"),
            })
        rows = [r for r in rows if (r["days_overdue"] or 0) > 30]
        rows.sort(key=lambda r: r["days_overdue"] or 0, reverse=True)
        return jsonify({
            "count": len(rows),
            "total_outstanding": round(sum(float(r["balance"] or 0) for r in rows), 2),
            "rows": rows,
        })
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 401


# --------------------------------------------------------------------------
# WEBHOOKS
# --------------------------------------------------------------------------
_recent_webhook_events = []


@app.route("/webhooks/zoho", methods=["POST"])
def zoho_webhook():
    if WEBHOOK_TOKEN and request.args.get("token") != WEBHOOK_TOKEN:
        return jsonify({"status": "error", "message": "invalid token"}), 403

    payload = request.get_json(silent=True) or {}
    event = {
        "received_at": datetime.utcnow().isoformat(),
        "payload": payload,
    }
    _recent_webhook_events.insert(0, event)
    del _recent_webhook_events[50:]

    return jsonify({"status": "received"}), 200


@app.route("/api/webhooks/recent")
@login_required
def api_webhooks_recent():
    return jsonify({"events": _recent_webhook_events[:20]})


# --------------------------------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------------------------------
@app.route("/")
def index():
    return jsonify({
        "service": "LedgerSync Backend",
        "status": "running",
        "app": "/app",
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=not IS_PRODUCTION)
