# Login System Backend

Secure login backend: registration, login, JWT sessions, role-based access control, bcrypt password hashing, SQLite database.

## Run
```bash
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
export SECRET_KEY="long-random-string"             # Windows: set SECRET_KEY=...
python app.py                                      # http://127.0.0.1:5000
```

## Endpoints
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | /register | – | `{username,email,password}` |
| POST | /login | – | `{username (or email),password}` → JWT |
| GET | /profile | Bearer | Current user |
| GET | /admin/users | Bearer (admin) | List users |

## Example
```bash
curl -X POST localhost:5000/register -H "Content-Type: application/json" -d '{"username":"alice","email":"a@x.com","password":"secret123"}'
curl -X POST localhost:5000/login -H "Content-Type: application/json" -d '{"username":"alice","password":"secret123"}'
curl localhost:5000/profile -H "Authorization: Bearer <token>"
```

## Admin user
`python create_admin.py admin admin@example.com StrongPass123`

## Security
bcrypt hashing, parameterized SQL, JWT with expiry, 5-failed-attempt lockout (15 min), input validation, generic error messages, role checks.

## Tests
`pip install pytest && pytest`
