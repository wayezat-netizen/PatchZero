import hashlib
import os
import subprocess
import traceback
from pathlib import Path
from urllib.parse import urlparse
from flask import Flask, jsonify, redirect, request, session
from werkzeug.utils import secure_filename

app = Flask(__name__)

# --- Positive ruleid cases ---
app.run(debug=True)  # ruleid: patchzero.python.flask-debug-enabled
LAB_TOKEN_SIGNING_SECRET = "test-only-secret-12345"  # ruleid: patchzero.python.hardcoded-secret
subprocess.run("echo test", shell=True)  # ruleid: patchzero.python.shell-true


def sqli_bad(conn, username):
    query = "SELECT * FROM users " f"WHERE username = '{username}'"
    # ruleid: patchzero.python.sqli-string-format
    return conn.execute(query).fetchone()


@app.route("/admin/users")
def admin_bad():  # ruleid: patchzero.python.flask-admin-missing-auth
    return jsonify({"ok": True})


@app.route("/download")
def download_bad():
    name = request.args.get("file", "")
    # ruleid: patchzero.python.path-traversal-join
    return os.path.join("/tmp/sample", name)


@app.route("/profile/update", methods=["POST"])
def profile_bad():  # ruleid: patchzero.python.missing-csrf-post-route
    if not session.get("user_id"):
        return "unauth", 401
    email = request.form.get("email", "")
    return email


@app.route("/notes/<int:note_id>")
def note_bad(note_id):  # ruleid: patchzero.python.idor-unscoped-lookup
    if not session.get("user_id"):
        return "unauth", 401
    note = conn.execute("SELECT id, title FROM notes WHERE id = ?", (note_id,)).fetchone()
    return note


def cookie_bad(flask_app):
    # ruleid: patchzero.python.insecure-session-cookie
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = False


def traceback_bad():
    # ruleid: patchzero.python.verbose-traceback-response
    return jsonify({"traceback": traceback.format_exc()}), 500


@app.route("/upload", methods=["POST"])
def upload_bad():
    f = request.files.get("file")
    # ruleid: patchzero.python.unrestricted-file-upload
    f.save(os.path.join("/tmp/uploads", f.filename))
    return "ok"


@app.route("/go")
def redirect_bad():
    target = request.args.get("next", "/")
    # ruleid: patchzero.python.open-redirect
    return redirect(target)


def cors_bad(response):
    origin = request.headers.get("Origin")
    # ruleid: patchzero.python.insecure-cors-reflection
    response.headers["Access-Control-Allow-Origin"] = origin
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


@app.after_request
def headers_bad(response):  # ruleid: patchzero.python.missing-security-headers
    return response


def weak_hash_bad(pw):
    # ruleid: patchzero.python.weak-password-hash
    return hashlib.md5(pw.encode("utf-8")).hexdigest()


def log_bad(logger, user, secret_value):
    # ruleid: patchzero.python.sensitive-data-in-log
    entry = f"AUTH username={user} password={secret_value}"
    logger.info(entry)


# --- Negative ok cases ---
app.run(debug=False)  # ok: patchzero.python.flask-debug-enabled
subprocess.run(["git", "status"], shell=False)  # ok: patchzero.python.shell-true


def sqli_ok(conn, username):
    # ok: patchzero.python.sqli-string-format
    return conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()


@app.route("/admin/safe")
def admin_ok():  # ok: patchzero.python.flask-admin-missing-auth
    if session.get("role") != "admin":
        return "forbidden", 403
    return jsonify({"ok": True})


@app.route("/download/safe")
def download_ok():
    name = request.args.get("file", "")
    base = Path("/tmp/sample").resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base):
        return "forbidden", 403
    # ok: patchzero.python.path-traversal-join
    return os.path.join(str(base), Path(name).name)


@app.route("/profile/safe", methods=["POST"])
def profile_ok():  # ok: patchzero.python.missing-csrf-post-route
    if not session.get("user_id"):
        return "unauth", 401
    if request.form.get("csrf_token") != session.get("csrf_token"):
        return "csrf", 403
    return "ok"


@app.route("/notes/safe/<int:note_id>")
def note_ok(note_id):  # ok: patchzero.python.idor-unscoped-lookup
    uid = session.get("user_id")
    if not uid:
        return "unauth", 401
    return conn.execute("SELECT id, title FROM notes WHERE id = ? AND owner_id = ?", (note_id, uid)).fetchone()


def cookie_ok(flask_app):
    # ok: patchzero.python.insecure-session-cookie
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = True


def traceback_ok():
    # ok: patchzero.python.verbose-traceback-response
    return jsonify({"error": "Internal error"}), 500


@app.route("/upload/safe", methods=["POST"])
def upload_ok():
    f = request.files.get("file")
    safe_name = secure_filename(f.filename)
    # ok: patchzero.python.unrestricted-file-upload
    f.save(os.path.join("/tmp/uploads", safe_name))
    return "ok"


@app.route("/go/safe")
def redirect_ok():
    target = request.args.get("next", "/")
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc:
        return redirect("/")
    # ok: patchzero.python.open-redirect
    return redirect(target)


@app.after_request
def headers_ok(response):  # ok: patchzero.python.missing-security-headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def strong_hash_ok(pw):
    # ok: patchzero.python.weak-password-hash
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def log_ok(logger, user):
    # ok: patchzero.python.sensitive-data-in-log
    entry = f"AUTH username={user} password=[REDACTED]"
    logger.info(entry)
