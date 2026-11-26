"""Password hashing (bcrypt) and JWT helpers."""
import datetime as dt
import os

import jwt

SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-me")
EXPIRY_MIN = int(os.environ.get("TOKEN_EXPIRY_MINUTES", "60"))

try:
    import bcrypt

    def hash_password(pw: str) -> str:
        return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(12)).decode()

    def verify_password(pw: str, hashed: str) -> bool:
        try:
            return bcrypt.checkpw(pw.encode(), hashed.encode())
        except ValueError:
            return False
except ImportError:  # fallback if bcrypt isn't installed
    from werkzeug.security import check_password_hash, generate_password_hash

    def hash_password(pw: str) -> str:
        return generate_password_hash(pw)

    def verify_password(pw: str, hashed: str) -> bool:
        return check_password_hash(hashed, pw)


def create_token(user_id: int, role: str) -> str:
    now = dt.datetime.now(dt.timezone.utc)
    payload = {"sub": str(user_id), "role": role, "iat": now,
               "exp": now + dt.timedelta(minutes=EXPIRY_MIN)}
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_token(token: str) -> dict:
    return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
