#!/usr/bin/env python3
"""
Vulnerable HTTPS Test Server v1.0
Intentionally insecure server for testing https_bypass.py toolkit.

Runs:
  HTTP  on port 5005
  HTTPS on port 5006 (self-signed cert, weak config)

Usage:
  python3 vuln_https_server.py
  python3 vuln_https_server.py --http-port 8080 --https-port 8443
"""

import argparse
import os
import ssl
import sys
import threading
import tempfile
import datetime
import signal

try:
    from flask import Flask, request, make_response, redirect, session
except ImportError:
    print("[!] Flask not installed. Run: apt install python3-flask")
    sys.exit(1)

# ──────────────────────────────────────────────
# Certificate generation using OpenSSL CLI
# ──────────────────────────────────────────────
def generate_self_signed_cert(cert_dir):
    """Generate a self-signed certificate with weak key size."""
    cert_path = os.path.join(cert_dir, "server.crt")
    key_path = os.path.join(cert_dir, "server.key")

    if os.path.exists(cert_path) and os.path.exists(key_path):
        return cert_path, key_path

    # Use openssl to generate a 1024-bit RSA key (intentionally weak)
    os.system(
        f'openssl req -x509 -newkey rsa:1024 -keyout {key_path} -out {cert_path} '
        f'-days 30 -nodes -subj "/C=US/ST=Test/L=Test/O=VulnCorp/CN=localhost" '
        f'-addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null'
    )
    return cert_path, key_path


# ──────────────────────────────────────────────
# Flask App
# ──────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = "super-insecure-secret-key-12345"  # Intentionally weak

HTTP_PORT = 5005
HTTPS_PORT = 5006


# ──────────────────────────────────────────────
# Middleware: intentionally NO security headers
# ──────────────────────────────────────────────
@app.after_request
def strip_security_headers(response):
    """Intentionally remove security headers and set insecure cookies."""
    # Remove any auto-added security headers
    for h in ["X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy",
              "Strict-Transport-Security", "Referrer-Policy", "Permissions-Policy",
              "X-XSS-Protection", "Cross-Origin-Opener-Policy",
              "Cross-Origin-Resource-Policy", "Cross-Origin-Embedder-Policy"]:
        response.headers.pop(h, None)

    # Intentionally add a weak/bad server header
    response.headers["Server"] = "VulnServer/1.0"
    response.headers["X-Powered-By"] = "VulnFramework/0.1"
    return response


# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────
@app.route("/")
def index():
    html = """<!DOCTYPE html>
<html>
<head><title>VulnCorp Portal</title></head>
<body>
<h1>Welcome to VulnCorp</h1>
<p>Navigate to:</p>
<ul>
  <li><a href="/login">Login</a></li>
  <li><a href="/dashboard">Dashboard</a></li>
  <li><a href="/profile">Profile</a></li>
  <li><a href="/api/data">API Data</a></li>
</ul>
<!-- Mixed content: loading script over HTTP on HTTPS page -->
<script src="http://127.0.0.1:5005/static/analytics.js"></script>
<img src="http://127.0.0.1:5005/static/logo.png" alt="logo">
<link rel="stylesheet" href="http://127.0.0.1:5005/static/style.css">
</body>
</html>"""
    resp = make_response(html)
    resp.headers["Content-Type"] = "text/html"
    return resp


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == "admin" and password == "password":
            # Set session cookie WITHOUT Secure flag (intentional vuln)
            resp = make_response(redirect("/dashboard"))
            resp.set_cookie("session_id", "abc123-insecure-session",
                            httponly=False, secure=False, samesite=None)
            resp.set_cookie("user_role", "admin",
                            httponly=False, secure=False, samesite=None)
            resp.set_cookie("tracking_id", "track-xyz-789",
                            httponly=False, secure=False, samesite=None)
            return resp
        return "Invalid credentials", 401

    # Login form with HTTP action on HTTPS page (mixed content form)
    html = """<!DOCTYPE html>
<html>
<head><title>Login - VulnCorp</title></head>
<body>
<h1>Login</h1>
<form method="POST" action="http://127.0.0.1:5005/login">
  <label>Username: <input type="text" name="username"></label><br>
  <label>Password: <input type="password" name="password"></label><br>
  <button type="submit">Login</button>
</form>
<!-- Insecure WebSocket connection -->
<script>
  var ws = new WebSocket("ws://127.0.0.1:5005/ws/notifications");
  ws.onmessage = function(e) { console.log(e.data); };
</script>
<script src="http://127.0.0.1:5005/static/login-helper.js"></script>
</body>
</html>"""
    resp = make_response(html)
    resp.headers["Content-Type"] = "text/html"
    return resp


@app.route("/dashboard")
def dashboard():
    html = """<!DOCTYPE html>
<html>
<head><title>Dashboard - VulnCorp</title></head>
<body>
<h1>Dashboard</h1>
<p>Welcome back! Your data is loaded securely... or is it?</p>
<div id="data"></div>
<!-- Mixed content: fetching API over HTTP -->
<script>
  fetch("http://127.0.0.1:5005/api/data")
    .then(r => r.json())
    .then(d => document.getElementById("data").textContent = JSON.stringify(d));
</script>
<iframe src="http://127.0.0.1:5005/widget"></iframe>
<img src="http://127.0.0.1:5005/static/dashboard-bg.png">
</body>
</html>"""
    resp = make_response(html)
    resp.headers["Content-Type"] = "text/html"
    return resp


@app.route("/profile")
def profile():
    html = """<!DOCTYPE html>
<html>
<head><title>Profile - VulnCorp</title></head>
<body>
<h1>User Profile</h1>
<form method="POST" action="http://127.0.0.1:5005/api/update-profile">
  <label>Name: <input type="text" name="name" value="John Doe"></label><br>
  <label>Email: <input type="email" name="email" value="john@vulncorp.com"></label><br>
  <button type="submit">Update</button>
</form>
<script src="http://127.0.0.1:5005/static/profile.js"></script>
<link rel="stylesheet" href="http://127.0.0.1:5005/static/profile.css">
</body>
</html>"""
    resp = make_response(html)
    resp.headers["Content-Type"] = "text/html"
    return resp


@app.route("/api/data")
def api_data():
    resp = make_response('{"users": [{"id": 1, "name": "admin"}, {"id": 2, "name": "user"}], "secret": "s3cr3t_api_key"}')
    resp.headers["Content-Type"] = "application/json"
    # No CORS headers set (intentional)
    return resp


@app.route("/api/update-profile", methods=["POST"])
def update_profile():
    return '{"status": "updated"}', 200


@app.route("/widget")
def widget():
    return "<h3>Widget loaded over HTTP</h3>", 200


@app.route("/static/<path:filename>")
def static_files(filename):
    """Serve fake static files."""
    if filename.endswith(".js"):
        return "// placeholder JS", 200, {"Content-Type": "application/javascript"}
    elif filename.endswith(".css"):
        return "/* placeholder CSS */", 200, {"Content-Type": "text/css"}
    elif filename.endswith(".png"):
        return b"\x89PNG\r\n", 200, {"Content-Type": "image/png"}
    return "", 404


@app.route("/redirect-test")
def redirect_test():
    """HTTP endpoint that does NOT redirect to HTTPS (vulnerability)."""
    return "<h1>This page should be HTTPS but isn't redirecting!</h1>", 200


@app.route("/health")
def health():
    return '{"status": "ok"}', 200


# ──────────────────────────────────────────────
# Server runners
# ──────────────────────────────────────────────
def run_http(port):
    """Run HTTP server."""
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)


def run_https(port, cert_path, key_path):
    """Run HTTPS server with intentionally weak SSL config."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    # Allow weak protocols if possible (intentional vulnerability)
    context.options &= ~ssl.OP_NO_SSLv3
    context.options &= ~ssl.OP_NO_TLSv1
    context.options &= ~ssl.OP_NO_TLSv1_1

    # Set weak cipher suites (intentional vulnerability)
    try:
        context.set_ciphers(
            "DEFAULT:!aNULL:+RC4:+3DES:+DES:+AES128-SHA:+AES256-SHA"
        )
    except ssl.SSLError:
        # Fallback if system doesn't allow weak ciphers
        context.set_ciphers("DEFAULT")

    context.load_cert_chain(cert_path, key_path)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False, ssl_context=context)


def main():
    parser = argparse.ArgumentParser(description="Vulnerable HTTPS Test Server")
    parser.add_argument("--http-port", type=int, default=5005, help="HTTP port (default: 5005)")
    parser.add_argument("--https-port", type=int, default=5006, help="HTTPS port (default: 5006)")
    args = parser.parse_args()

    global HTTP_PORT, HTTPS_PORT
    HTTP_PORT = args.http_port
    HTTPS_PORT = args.https_port

    # Generate certs
    cert_dir = tempfile.mkdtemp(prefix="vuln_https_")
    cert_path, key_path = generate_self_signed_cert(cert_dir)
    print(f"[*] Certificate: {cert_path}")
    print(f"[*] Key: {key_path}")

    print(f"[*] Starting HTTP  server on port {HTTP_PORT}...")
    print(f"[*] Starting HTTPS server on port {HTTPS_PORT}...")

    # Run HTTP in background thread
    http_thread = threading.Thread(target=run_http, args=(HTTP_PORT,), daemon=True)
    http_thread.start()

    # Run HTTPS in background thread
    https_thread = threading.Thread(target=run_https, args=(HTTPS_PORT, cert_path, key_path), daemon=True)
    https_thread.start()

    print(f"[+] HTTP  → http://127.0.0.1:{HTTP_PORT}")
    print(f"[+] HTTPS → https://127.0.0.1:{HTTPS_PORT}")
    print("[*] Press Ctrl+C to stop")

    try:
        signal.pause()
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
        sys.exit(0)


if __name__ == "__main__":
    main()
