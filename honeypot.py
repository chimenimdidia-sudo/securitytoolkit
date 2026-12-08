import time
from flask import Flask, render_template, request
from modules.db import init_db, add_alert

app = Flask(__name__)
init_db()

MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300

attempts = {}
locked_until = {}


@app.route("/", methods=["GET", "POST"])
@app.route("/admin", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def fake_login():
    ip = request.remote_addr
    now = time.time()

    if locked_until.get(ip, 0) > now:
        wait = int(locked_until[ip] - now)
        message = "Too many failed attempts. Try again in " + str(wait) + " seconds."
        return render_template("fake_login.html", error=message), 429

    error = None
    if request.method == "POST":
        username = request.form.get("username", "")[:50]
        password = request.form.get("password", "")[:50]
        agent = request.headers.get("User-Agent", "unknown")[:80]

        attempts[ip] = attempts.get(ip, 0) + 1
        count = attempts[ip]

        if count >= MAX_ATTEMPTS:
            severity = "high"
            note = ("possible brute force, attempt " + str(count) +
                    ", locked out for " + str(LOCKOUT_SECONDS // 60) + " minutes")
            locked_until[ip] = now + LOCKOUT_SECONDS
            attempts[ip] = 0
        else:
            severity = "medium"
            note = "attempt " + str(count)

        details = ("IP " + ip + " tried username '" + username +
                   "' and password '" + password + "' (" + note + ") | " + agent)
        add_alert("Honeypot", severity, details)

        error = "Invalid username or password."
    return render_template("fake_login.html", error=error)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)