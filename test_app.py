import os, tempfile
os.environ["DATABASE"] = os.path.join(tempfile.mkdtemp(), "t.db")
import app as appmod, db
from security import hash_password

c = appmod.app.test_client()

def test_flow():
    r = c.post("/register", json={"username": "alice", "email": "a@x.com", "password": "secret123"})
    assert r.status_code == 201
    assert c.post("/register", json={"username": "alice", "email": "a@x.com", "password": "secret123"}).status_code == 409
    assert c.post("/register", json={"username": "bob", "email": "b@x.com", "password": "weak"}).status_code == 400
    assert c.get("/profile").status_code == 401
    tok = c.post("/login", json={"username": "alice", "password": "secret123"}).json["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    assert c.get("/profile", headers=h).json["username"] == "alice"
    assert c.get("/admin/users", headers=h).status_code == 403
    db.create_user("root", "r@x.com", hash_password("admin1234"), "admin")
    at = c.post("/login", json={"username": "root", "password": "admin1234"}).json["access_token"]
    assert c.get("/admin/users", headers={"Authorization": f"Bearer {at}"}).status_code == 200

def test_lockout():
    c.post("/register", json={"username": "carl", "email": "c@x.com", "password": "secret123"})
    for _ in range(5):
        assert c.post("/login", json={"username": "carl", "password": "wrong"}).status_code == 401
    assert c.post("/login", json={"username": "carl", "password": "secret123"}).status_code == 429
