"""Login System Backend - Flask + SQLite + JWT + bcrypt."""
import datetime as dt
import re
import sqlite3
from functools import wraps

import jwt
from flask import Flask, g, jsonify, request

import db
from security import create_token, decode_token, hash_password, verify_password

MAX_ATTEMPTS = 5
LOCK_MINUTES = 15
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

app = Flask(__name__)
db.init_db()


def err(msg, code):
    return jsonify({"error": msg}), code


# ---------- access control ----------
def login_required(roles=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return err("Missing bearer token", 401)
            try:
                data = decode_token(header[7:])
            except jwt.ExpiredSignatureError:
                return err("Token expired", 401)
            except jwt.InvalidTokenError:
                return err("Invalid token", 401)
            user = db.find_by_id(int(data["sub"]))
            if not user:
                return err("User not found", 401)
            if roles and user["role"] not in roles:
                return err("Forbidden", 403)
            g.user = user
            return fn(*a, **kw)
        return wrapper
    return deco


# ---------- routes ----------
@app.get("/")
def health():
    return jsonify({"status": "ok", "service": "login-system-backend"})


@app.post("/register")
def register():
    d = request.get_json(silent=True) or {}
    username = str(d.get("username", "")).strip()
    email = str(d.get("email", "")).strip().lower()
    password = str(d.get("password", ""))
    if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
        return err("Username must be 3-30 chars (letters, digits, _)", 400)
    if not EMAIL_RE.match(email):
        return err("Invalid email", 400)
    if (len(password) < 8 or not re.search(r"[A-Za-z]", password)
            or not re.search(r"\d", password)):
        return err("Password must be 8+ chars with letters and digits", 400)
    try:
        uid = db.create_user(username, email, hash_password(password))
    except sqlite3.IntegrityError:
        return err("Username or email already exists", 409)
    return jsonify({"message": "Registered", "id": uid}), 201


@app.post("/login")
def login():
    d = request.get_json(silent=True) or {}
    ident = str(d.get("username", "")).strip()
    password = str(d.get("password", ""))
    if not ident or not password:
        return err("Username/email and password required", 400)

    user = db.find_by_login(ident)
    if not user:
        return err("Invalid credentials", 401)

    now = dt.datetime.now(dt.timezone.utc)
    if user["locked_until"] and dt.datetime.fromisoformat(user["locked_until"]) > now:
        return err("Account temporarily locked. Try again later.", 429)

    if not verify_password(password, user["password_hash"]):
        attempts = user["failed_attempts"] + 1
        locked = None
        if attempts >= MAX_ATTEMPTS:
            locked = (now + dt.timedelta(minutes=LOCK_MINUTES)).isoformat()
            attempts = 0
        db.set_attempts(user["id"], attempts, locked)
        return err("Invalid credentials", 401)

    db.set_attempts(user["id"], 0, None)
    return jsonify({"access_token": create_token(user["id"], user["role"]),
                    "token_type": "Bearer"})


@app.get("/profile")
@login_required()
def profile():
    u = g.user
    return jsonify({"id": u["id"], "username": u["username"],
                    "email": u["email"], "role": u["role"]})


@app.get("/admin/users")
@login_required(roles=["admin"])
def admin_users():
    return jsonify([dict(r) for r in db.list_users()])


if __name__ == "__main__":
    app.run(debug=False, port=5000)
