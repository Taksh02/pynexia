"""SQLite database layer (parameterized queries only -> no SQL injection)."""
import os
import sqlite3

DATABASE = os.environ.get("DATABASE", "users.db")


def get_conn():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")


def create_user(username, email, password_hash, role="user"):
    with get_conn() as c:
        cur = c.execute(
            "INSERT INTO users (username,email,password_hash,role) VALUES (?,?,?,?)",
            (username, email, password_hash, role))
        return cur.lastrowid


def find_by_login(identifier):
    with get_conn() as c:
        return c.execute("SELECT * FROM users WHERE username=? OR email=?",
                         (identifier, identifier.lower())).fetchone()


def find_by_id(uid):
    with get_conn() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def list_users():
    with get_conn() as c:
        return c.execute("SELECT id,username,email,role,created_at FROM users").fetchall()


def set_attempts(uid, attempts, locked_until=None):
    with get_conn() as c:
        c.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                  (attempts, locked_until, uid))
