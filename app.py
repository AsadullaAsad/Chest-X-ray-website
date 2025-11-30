from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
)
import sqlite3
import os
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Secret key for sessions (change this for production)
app.secret_key = "change-this-key-for-production"

# SQLite DB path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "chestx_secure.db")

# Basic blocklist of common consumer email providers so signups require an organization/clinic address
BLOCKED_PUBLIC_EMAILS = {
    'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'icloud.com',
    'protonmail.com', 'yandex.com', 'mail.com', 'gmx.com'
}


# ---------- DATABASE HELPERS ----------

def get_db_connection():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the users table if it doesn't exist and ensure one admin exists."""
    conn = get_db_connection()
    cur = conn.cursor()

    # users table: now with name + role
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        );
        """
    )
    conn.commit()

    # Ensure at least one admin exists
    cur.execute("SELECT COUNT(*) AS c FROM users WHERE role = 'admin'")
    row = cur.fetchone()
    admin_count = row["c"] if row else 0

    if admin_count == 0:
        # Default admin account – CHANGE EMAIL & PASSWORD in real deployment
        default_email = "admin@clinic.org"
        default_password = "admin123"
        password_hash = generate_password_hash(default_password)
        cur.execute(
            """
            INSERT INTO users (name, email, password_hash, role)
            VALUES (?, ?, ?, 'admin')
            """,
            ("Default Admin", default_email, password_hash),
        )
        conn.commit()
        print("Created default admin account:",
              default_email, "password:", default_password)

    conn.close()


# Run DB init at startup
init_db()


# ---------- AUTH DECORATORS ----------

def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("signin"))
        return view_func(*args, **kwargs)
    return wrapper


def admin_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("signin"))
        if session.get("user_role") != "admin":
            # Simple forbidden response; you can change to render a template if you want
            return "Forbidden: admin access only.", 403
        return view_func(*args, **kwargs)
    return wrapper


# ---------- BASIC PAGES ----------

@app.route("/")
def home():
    return render_template("home.html")


@app.route("/upload", methods=["GET", "POST"])
@login_required  # require login to upload
def upload_page():
    message = None

    if request.method == "POST":
        # TODO: add real encryption + saving logic later
        message = (
            "Study received. In the full system this image will be encrypted using "
            "your access code and stored securely."
        )

    return render_template("upload.html", message=message)


@app.route("/predict", methods=["GET", "POST"])
@login_required  # require login to predict
def predict_page():
    results = None

    if request.method == "POST":
        # TODO: replace with real decryption + model prediction later
        results = {
            "Atelectasis": 0.21,
            "Cardiomegaly": 0.68,
            "Effusion": 0.39,
            "Infiltration": 0.12,
        }

    return render_template("predict.html", results=results)


# ---------- SIGN UP (REGISTER) ----------

@app.route("/signup", methods=["GET", "POST"])
def signup():
    error = None

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        # 1) Required fields
        if not email or not password or not confirm:
            error = "Please fill in all required fields."
            return render_template("signup.html", error=error)

        # 2) Password match
        if password != confirm:
            error = "Passwords do not match. Please try again."
            return render_template("signup.html", error=error)

        conn = get_db_connection()
        cur = conn.cursor()

        # 3) Check if email already exists
        # 3a) Validate email domain - disallow common consumer providers
        try:
            domain = email.split("@", 1)[1]
        except IndexError:
            conn.close()
            error = "Please enter a valid clinic email address (e.g. name@your-clinic.org)."
            return render_template("signup.html", error=error)

        if domain in BLOCKED_PUBLIC_EMAILS:
            conn.close()
            error = (
                "Please sign up with your clinic or organization email — public providers like "
                "gmail.com or yahoo.com are not accepted."
            )
            return render_template("signup.html", error=error)

        cur.execute("SELECT id FROM users WHERE email = ?", (email,))
        existing = cur.fetchone()
        if existing:
            conn.close()
            error = "An account with this email already exists."
            return render_template("signup.html", error=error)

        # 4) Hash password & insert new user (role = 'user')
        password_hash = generate_password_hash(password)
        cur.execute(
            "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, 'user')",
            (name, email, password_hash),
        )
        conn.commit()
        conn.close()

        # 5) Redirect to sign in after success
        return redirect(url_for("signin"))

    return render_template("signup.html", error=error)


# ---------- SIGN IN (LOGIN) ----------

@app.route("/signin", methods=["GET", "POST"])
def signin():
    error = None

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cur.fetchone()
        conn.close()

        if user is None:
            error = "No account found with this email."
            # if called via AJAX return JSON instead of re-render
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify(success=False, error=error), 401
            return render_template("signin.html", error=error)

        if not check_password_hash(user["password_hash"], password):
            error = "Incorrect password. Please try again."
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify(success=False, error=error), 401
            return render_template("signin.html", error=error)

        # Login success – store in session
        session["user_id"] = user["id"]
        session["user_email"] = user["email"]
        session["user_name"] = user["name"]
        session["user_role"] = user["role"]

        # If the request is AJAX (fetch), return JSON so client can redirect without full reload
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
            return jsonify(success=True, redirect=url_for('home'))

        return redirect(url_for("home"))

    return render_template("signin.html", error=error)


# ---------- LOGOUT ----------

@app.route("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))


# ---------- ADMIN: LIST USERS ----------

@app.route("/admin/users")
@admin_required
def admin_users():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, name, email, role FROM users ORDER BY id ASC")
    users = cur.fetchall()
    conn.close()
    return render_template("admin_users.html", users=users)


# ---------- ADMIN: DELETE USER ----------

@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    # prevent admin from deleting themselves by accident (optional)
    if user_id == session.get("user_id"):
        return "You cannot delete your own admin account while logged in.", 400

    conn = get_db_connection()
    cur = conn.cursor()

    # Optional: block deleting other admins
    cur.execute("SELECT role FROM users WHERE id = ?", (user_id,))
    user = cur.fetchone()
    if not user:
        conn.close()
        return redirect(url_for("admin_users"))

    if user["role"] == "admin":
        conn.close()
        return "Deleting other admin accounts is not allowed in this simple panel.", 400

    cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    return redirect(url_for("admin_users"))


# ---------- MAIN ----------

if __name__ == "__main__":
    app.run(debug=True)
