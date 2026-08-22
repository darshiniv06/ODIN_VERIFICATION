import time
import threading
from flask import Flask, request, Response, make_response

app = Flask("CsrfTestApp")

VALID_SESSION_COOKIE = "valid_session_123"
VALID_CSRF_TOKEN = "valid_csrf_token_xyz"

VULNERABLE_FORM_HTML = """
<!DOCTYPE html>
<html>
<head><title>Vulnerable CSRF Transfer</title></head>
<body>
  <h2>Transfer Funds (Vulnerable - No CSRF Token)</h2>
  <form action="/transfer" method="POST">
    <label>Recipient:</label>
    <input type="text" name="recipient" value="attacker" /><br/>
    <label>Amount:</label>
    <input type="text" name="amount" value="1000" /><br/>
    <input type="submit" value="Transfer Funds" />
  </form>
</body>
</html>
"""

PROTECTED_FORM_HTML = """
<!DOCTYPE html>
<html>
<head><title>Protected CSRF Transfer</title></head>
<body>
  <h2>Transfer Funds (Protected - CSRF Token Required)</h2>
  <form action="/protected-transfer" method="POST">
    <input type="hidden" name="csrf_token" value="valid_csrf_token_xyz" />
    <label>Recipient:</label>
    <input type="text" name="recipient" value="bob" /><br/>
    <label>Amount:</label>
    <input type="text" name="amount" value="50" /><br/>
    <input type="submit" value="Transfer Funds" />
  </form>
</body>
</html>
"""

@app.route("/vulnerable-form", methods=["GET", "POST"])
def vulnerable_form():
    if request.method == "POST":
        return transfer()
    resp = make_response(VULNERABLE_FORM_HTML)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    return resp

@app.route("/transfer", methods=["POST"])
def transfer():
    cookie = request.cookies.get("sessionid")
    if cookie != VALID_SESSION_COOKIE:
        return "401 Unauthorized - Invalid Session Cookie", 401
    
    # Vulnerable state-changing action (No CSRF check)
    recipient = request.form.get("recipient", "unknown")
    amount = request.form.get("amount", "0")
    return f"<h2>Transfer Successful!</h2><p>Transferred ${amount} to {recipient}</p>", 200

@app.route("/protected-form", methods=["GET", "POST"])
def protected_form():
    print(f"[PROTECTED-FORM] Method: {request.method} | Cookie: {request.cookies.get('sessionid')} | Form: {dict(request.form)}")
    if request.method == "POST":
        return protected_transfer()
    resp = make_response(PROTECTED_FORM_HTML)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    return resp

@app.route("/protected-transfer", methods=["POST"])
def protected_transfer():
    cookie = request.cookies.get("sessionid")
    token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    print(f"[PROTECTED-TRANSFER REQ] Method: {request.method} | Cookie: {cookie} | Form: {dict(request.form)}")
    if cookie != VALID_SESSION_COOKIE:
        print("[PROTECTED-TRANSFER RESP] 401 Unauthorized")
        return "401 Unauthorized - Invalid Session Cookie", 401

    if not token or token != VALID_CSRF_TOKEN:
        print("[PROTECTED-TRANSFER RESP] 403 Forbidden")
        return "403 Forbidden - Invalid or Missing CSRF Token", 403

    recipient = request.form.get("recipient", "unknown")
    amount = request.form.get("amount", "0")
    print("[PROTECTED-TRANSFER RESP] 200 OK")
    return f"<h2>Protected Transfer Successful!</h2><p>Transferred ${amount} to {recipient}</p>", 200

class CsrfTestServer:
    def __init__(self, host="127.0.0.1", port=5050):
        self.host = host
        self.port = port
        self.server_thread = None

    def start(self):
        from werkzeug.serving import make_server
        self.server = make_server(self.host, self.port, app)
        self.server_thread = threading.Thread(target=self.server.serve_forever)
        self.server_thread.daemon = True
        self.server_thread.start()
        time.sleep(0.5)

    def stop(self):
        if self.server:
            self.server.shutdown()

if __name__ == "__main__":
    server = CsrfTestServer()
    server.start()
    print("CsrfTestServer running on http://127.0.0.1:5050")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop()
