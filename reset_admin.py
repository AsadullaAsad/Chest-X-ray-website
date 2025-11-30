import sqlite3
from werkzeug.security import generate_password_hash

# 👉 Set this to your actual DB file name.
# If your app uses "user.db", change it here.
DB_PATH = "users.db"   # or "user.db"

NEW_EMAIL = "admin@clinic.org"   # put your desired admin email
NEW_PASSWORD = "Admin1234"               # put your desired admin password

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

# 1) Make sure the users table exists (same schema as in app.py)
cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user'
    )
""")

# 2) Check if an admin user already exists
cur.execute("SELECT id FROM users WHERE role = 'admin'")
row = cur.fetchone()

pw_hash = generate_password_hash(NEW_PASSWORD)

if row is None:
    # No admin yet → create one
    cur.execute(
        "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, 'admin')",
        ("Admin", NEW_EMAIL, pw_hash),
    )
    print("✅ Created new admin user.")
else:
    # Admin exists → update email + password
    cur.execute(
        "UPDATE users SET email = ?, password_hash = ? WHERE role = 'admin'",
        (NEW_EMAIL, pw_hash),
    )
    print("✅ Updated existing admin user.")

conn.commit()
conn.close()
print("✅ Done.")
