"""Usage: python create_admin.py <username> <email> <password>"""
import sys
import db
from security import hash_password

db.init_db()
u, e, p = sys.argv[1:4]
print("Admin created, id =", db.create_user(u, e.lower(), hash_password(p), "admin"))
