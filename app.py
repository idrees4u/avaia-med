import math
import os
import re
import secrets
import sqlite3
import time
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, g, flash, session
from werkzeug.security import generate_password_hash, check_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

try:
    import libsql
except ImportError:
    libsql = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE_DIR, "hospital.db")


TURSO_URL = os.getenv("TURSO_DATABASE_URL")
TURSO_TOKEN = os.getenv("TURSO_AUTH_TOKEN")


def load_secret():
    """SECRET_KEY from the environment (use this on Vercel). Locally, a random
    key is created once and kept in .secret_key so logins survive restarts."""
    key = os.getenv("SECRET_KEY")
    if key:
        return key
    path = os.path.join(BASE_DIR, ".secret_key")
    try:
        with open(path) as f:
            saved = f.read().strip()
            if saved:
                return saved
    except OSError:
        pass
    key = secrets.token_hex(32)
    try:
        with open(path, "w") as f:
            f.write(key)
    except OSError:
        pass
    return key


app = Flask(__name__)
app.secret_key = load_secret()
app.config.update(
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_HTTPONLY=True,
    # Set COOKIE_SECURE=1 once the site is served over HTTPS.
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
)

# Allow sign up block 
ALLOW_SIGNUP = os.getenv("ALLOW_SIGNUP", "1") == "1"
USERNAME_RE = re.compile(r"^[a-z0-9_.]{3,30}$")
PUBLIC_ENDPOINTS = {"login", "signup", "setup", "static"}

# Login throttle: to block many login attempt
# blocks further attempts until the oldest one expires.
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = 600  # seconds

GENDERS = ("Female", "Male", "Other")
PHONE_RE = re.compile(r"^[0-9+()\-\s]{7,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

OTHER = "__other__"
SPECIALTIES = [
    "General practice", "Internal medicine", "Cardiology", "Pediatrics",
    "Obstetrics and gynecology", "Surgery", "Orthopedics", "Neurology",
    "Dermatology", "ENT", "Ophthalmology", "Dentistry", "Psychiatry",
    "Radiology", "Emergency medicine",
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'staff',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, age INTEGER, gender TEXT,
    phone TEXT, address TEXT, history TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS doctors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, specialty TEXT, phone TEXT,
    email TEXT, available_days TEXT
);
CREATE TABLE IF NOT EXISTS appointments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL, doctor_id INTEGER NOT NULL,
    date TEXT NOT NULL, time TEXT NOT NULL, reason TEXT,
    status TEXT DEFAULT 'Scheduled'
);
CREATE TABLE IF NOT EXISTS bills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL, description TEXT,
    amount REAL NOT NULL, status TEXT DEFAULT 'Unpaid',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    paid_by TEXT, paid_at TEXT
);
CREATE TABLE IF NOT EXISTS login_failures (
    username TEXT NOT NULL,
    ts REAL NOT NULL
);
"""


def connect_db():
    """Open a database connection.

    Turso first (data lives in the cloud and survives restarts),
    local SQLite file second (Pybox / no Turso values set).
    """
    if TURSO_URL and libsql is not None:
        return libsql.connect(database=TURSO_URL, auth_token=TURSO_TOKEN)
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db


def get_db():
    if "db" not in g:
        g.db = connect_db()
    return g.db


@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = connect_db()
    # sqlite3-only shortcut, the remote driver does not have it.
    for stmt in SCHEMA.split(";"):
        stmt = stmt.strip()
        if stmt:
            db.execute(stmt)
    # Older databases: add the payment-tracking columns without losing data.
    for col in ("paid_by", "paid_at"):
        try:
            db.execute(f"ALTER TABLE bills ADD COLUMN {col} TEXT")
        except Exception:
            pass
    db.commit()
    db.close()


def q(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    cols = [d[0] for d in cur.description] if cur.description else []
    rows = [dict(zip(cols, row)) for row in cur.fetchall()]
    if one:
        return rows[0] if rows else None
    return rows


def run(sql, args=()):
    db = get_db()
    db.execute(sql, args)
    db.commit()


# ---------- Auth ----------
def user_count():
    return q("SELECT COUNT(*) c FROM users", one=True)["c"]


@app.before_request
def require_login():
    g.user = None
    uid = session.get("uid")
    if uid:
        g.user = q("SELECT id, username, role FROM users WHERE id=?", (uid,), one=True)
        if g.user is None:
            session.clear()
    if request.endpoint is None or request.endpoint in PUBLIC_ENDPOINTS:
        return
    if g.user is None:
        if user_count() == 0:
            return redirect(url_for("setup"))
        nxt = request.full_path.rstrip("?") if request.method == "GET" else None
        return redirect(url_for("login", next=nxt))


@app.context_processor
def inject_user():
    return {"current_user": g.get("user"), "allow_signup": ALLOW_SIGNUP}


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp


@app.errorhandler(405)
def method_not_allowed(e):
    """Wrong method for this page, e.g. the browser re-sent a POST when
    switching between mobile and desktop view.

    Instead of Flask's plain "Method Not Allowed" page, send the user
    back to the dashboard. require_login will send them to login/setup
    first if they are not signed in yet."""
    return redirect(url_for("dashboard"))


def login_wait_seconds(key):
    """Seconds left before this username may try again (0 means allowed)."""
    now = time.time()
    row = q("SELECT COUNT(*) c, MIN(ts) oldest FROM login_failures WHERE username=? AND ts>?",
            (key, now - LOGIN_WINDOW), one=True)
    if row["c"] >= LOGIN_MAX_FAILS:
        return int(row["oldest"] + LOGIN_WINDOW - now) + 1
    return 0


def record_login_failure(key):
    now = time.time()
    db = get_db()
    db.execute("DELETE FROM login_failures WHERE ts<?", (now - LOGIN_WINDOW,))
    db.execute("INSERT INTO login_failures (username, ts) VALUES (?,?)", (key, now))
    db.commit()


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user or g.user["role"] != "admin":
            flash("Only an admin can do that.", "error")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


def safe_next(target):
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("dashboard")


def validate_new_user(form):
    username = form.get("username", "").strip().lower()
    password = form.get("password", "")
    if not USERNAME_RE.match(username):
        return None, None, "Username must be 3 to 30 characters: letters, numbers, dot or underscore."
    if len(password) < 8:
        return None, None, "Password must be at least 8 characters."
    if password != form.get("confirm", ""):
        return None, None, "The two passwords don't match."
    if q("SELECT id FROM users WHERE username=?", (username,), one=True):
        return None, None, "That username is already taken."
    return username, password, None


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if user_count() > 0:
        return redirect(url_for("login"))
    if request.method == "POST":
        username, password, err = validate_new_user(request.form)
        if err:
            flash(err, "error")
        else:
            db = get_db()
            cur = db.execute("INSERT INTO users (username, password_hash, role) VALUES (?,?,'admin')",
                             (username, generate_password_hash(password)))
            db.commit()
            session.clear()
            session["uid"] = cur.lastrowid
            flash("Admin account created. Welcome.")
            return redirect(url_for("dashboard"))
    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if user_count() == 0:
        return redirect(url_for("setup"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        key = username[:60]
        wait = login_wait_seconds(key)
        if wait:
            minutes = max(1, -(-wait // 60))
            flash(f"Too many failed attempts. Try again in about {minutes} minute(s).", "error")
            return render_template("login.html"), 429
        u = q("SELECT * FROM users WHERE username=?", (username,), one=True)
        if u and check_password_hash(u["password_hash"], password):
            run("DELETE FROM login_failures WHERE username=?", (key,))
            session.clear()
            session["uid"] = u["id"]
            return redirect(safe_next(request.args.get("next")))
        record_login_failure(key)
        flash("Wrong username or password.", "error")
    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if g.user:
        return redirect(url_for("dashboard"))
    if user_count() == 0:
        return redirect(url_for("setup"))
    if not ALLOW_SIGNUP:
        flash("Signup is closed. Ask an admin for an account.", "error")
        return redirect(url_for("login"))
    if request.method == "POST":
        username, password, err = validate_new_user(request.form)
        if err:
            flash(err, "error")
        else:
            run("INSERT INTO users (username, password_hash, role) VALUES (?,?,'staff')",
                (username, generate_password_hash(password)))
            flash("Account created. You can sign in now.")
            return redirect(url_for("login"))
    return render_template("signup.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Signed out.")
    return redirect(url_for("login"))


# ---------- Admin ----------
@app.route("/admin")
@admin_required
def admin():
    stats = {
        "revenue": q("SELECT COALESCE(SUM(amount),0) s FROM bills WHERE status='Paid'", one=True)["s"],
        "unpaid": q("SELECT COALESCE(SUM(amount),0) s FROM bills WHERE status='Unpaid'", one=True)["s"],
        "appointments": q("SELECT COUNT(*) c FROM appointments", one=True)["c"],
        "accounts": user_count(),
    }
    per_doctor = q("""SELECT d.id, d.name, d.specialty,
                             COUNT(a.id) AS total,
                             COUNT(a.id) FILTER (WHERE a.status='Scheduled') AS scheduled,
                             COUNT(a.id) FILTER (WHERE a.status='Completed') AS completed,
                             COUNT(a.id) FILTER (WHERE a.status='Cancelled') AS cancelled
                      FROM doctors d LEFT JOIN appointments a ON a.doctor_id=d.id
                      GROUP BY d.id ORDER BY total DESC, d.name""")
    users = q("SELECT id, username, role, created_at FROM users ORDER BY role, username")
    return render_template("admin.html", stats=stats, per_doctor=per_doctor, users=users)


@app.route("/admin/users/<int:uid>/role", methods=["POST"])
@admin_required
def user_role(uid):
    role = request.form.get("role")
    u = q("SELECT username FROM users WHERE id=?", (uid,), one=True)
    if not u or role not in ("admin", "staff"):
        return redirect(url_for("admin"))
    if uid == g.user["id"]:
        flash("You can't change your own role.", "error")
        return redirect(url_for("admin"))
    run("UPDATE users SET role=? WHERE id=?", (role, uid))
    flash(f"{u['username']} is now {role}.")
    return redirect(url_for("admin"))


@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@admin_required
def user_delete(uid):
    u = q("SELECT username FROM users WHERE id=?", (uid,), one=True)
    if not u:
        return redirect(url_for("admin"))
    if uid == g.user["id"]:
        flash("You can't delete your own account.", "error")
        return redirect(url_for("admin"))
    run("DELETE FROM users WHERE id=?", (uid,))
    flash(f"Account {u['username']} deleted.")
    return redirect(url_for("admin"))


def parse_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def parse_time(value):
    try:
        return datetime.strptime(value, "%H:%M").strftime("%H:%M")
    except (TypeError, ValueError):
        return None


def valid_future_date(day):
    """True when the date is today or later.
    The server runs on UTC, so allow one day of margin for users in
    timezones behind UTC. The browser enforces the exact local date."""
    return day is not None and day >= date.today() - timedelta(days=1)


def squash(value):
    """Trim and collapse repeated spaces."""
    return " ".join((value or "").split())


def clean_patient(f):
    name = squash(f.get("name"))
    age_raw = f.get("age", "").strip()
    gender = f.get("gender", "").strip()
    phone = f.get("phone", "").strip()
    address = squash(f.get("address"))
    history = (f.get("history") or "").strip()

    if not 2 <= len(name) <= 100:
        return None, "Enter the patient's full name (2 to 100 characters)."
    age = None
    if age_raw:
        if not re.fullmatch(r"[0-9]{1,3}", age_raw) or int(age_raw) > 130:
            return None, "Age must be a whole number from 0 to 130."
        age = int(age_raw)
    if gender and gender not in GENDERS:
        return None, "Choose a gender from the list."
    if phone and not PHONE_RE.match(phone):
        return None, "Enter a valid phone number (7 to 20 digits, + - ( ) allowed)."
    if len(address) > 200:
        return None, "The address is too long (200 characters at most)."
    if len(history) > 2000:
        return None, "The medical history is too long (2000 characters at most)."
    return {"name": name, "age": age, "gender": gender or None, "phone": phone or None,
            "address": address or None, "history": history or None}, None


def clean_doctor(f):
    name = squash(f.get("name"))
    specialty = f.get("specialty", "").strip()
    phone = f.get("phone", "").strip()
    email = f.get("email", "").strip()
    days = squash(f.get("available_days"))

    if not 2 <= len(name) <= 100:
        return None, "Enter the doctor's full name (2 to 100 characters)."
    if specialty == OTHER:
        specialty = squash(f.get("specialty_other"))
        if not specialty:
            return None, "Type the specialty, or choose one from the list."
    elif specialty and specialty not in SPECIALTIES:
        return None, "Choose a specialty from the list."
    if len(specialty) > 60:
        return None, "The specialty is too long (60 characters at most)."
    if phone and not PHONE_RE.match(phone):
        return None, "Enter a valid phone number (7 to 20 digits, + - ( ) allowed)."
    if email and (len(email) > 120 or not EMAIL_RE.match(email)):
        return None, "Enter a valid email address, or leave it empty."
    if len(days) > 60:
        return None, "Available days is too long (60 characters at most)."
    return {"name": name, "specialty": specialty or None, "phone": phone or None,
            "email": email or None, "available_days": days or None}, None


# ---------- Dashboard ----------
@app.route("/")
def dashboard():
    stats = {
        "patients": q("SELECT COUNT(*) c FROM patients", one=True)["c"],
        "doctors": q("SELECT COUNT(*) c FROM doctors", one=True)["c"],
        "appointments": q("SELECT COUNT(*) c FROM appointments WHERE status='Scheduled'", one=True)["c"],
        "unpaid": q("SELECT COALESCE(SUM(amount),0) s FROM bills WHERE status='Unpaid'", one=True)["s"],
    }
    upcoming = q("""SELECT a.*, p.name AS patient, d.name AS doctor
                    FROM appointments a
                    JOIN patients p ON p.id=a.patient_id
                    JOIN doctors d ON d.id=a.doctor_id
                    WHERE a.status='Scheduled' AND a.date >= ?
                    ORDER BY a.date, a.time LIMIT 5""", (date.today().isoformat(),))
    recent = q("SELECT * FROM patients ORDER BY id DESC LIMIT 5")
    return render_template("dashboard.html", stats=stats, upcoming=upcoming, recent=recent)


# ---------- Patients ----------
@app.route("/patients")
def patients():
    return render_template("patients.html", patients=q("SELECT * FROM patients ORDER BY name"))


@app.route("/patients/new", methods=["GET", "POST"])
def patient_new():
    if request.method == "POST":
        data, err = clean_patient(request.form)
        if err:
            flash(err, "error")
        else:
            run("INSERT INTO patients (name, age, gender, phone, address, history) VALUES (?,?,?,?,?,?)",
                (data["name"], data["age"], data["gender"], data["phone"],
                 data["address"], data["history"]))
            flash("Patient registered.")
            return redirect(url_for("patients"))
    return render_template("patient_form.html", form=request.form)


@app.route("/patients/<int:pid>")
def patient_detail(pid):
    p = q("SELECT * FROM patients WHERE id=?", (pid,), one=True)
    if not p:
        return redirect(url_for("patients"))
    appts = q("""SELECT a.*, d.name AS doctor FROM appointments a
                 JOIN doctors d ON d.id=a.doctor_id
                 WHERE a.patient_id=? ORDER BY a.date DESC""", (pid,))
    bills = q("SELECT * FROM bills WHERE patient_id=? ORDER BY id DESC", (pid,))
    return render_template("patient_detail.html", p=p, appts=appts, bills=bills)


@app.route("/patients/<int:pid>/delete", methods=["POST"])
@admin_required
def patient_delete(pid):
    p = q("SELECT name FROM patients WHERE id=?", (pid,), one=True)
    if not p:
        return redirect(url_for("patients"))
    unpaid = q("SELECT COUNT(*) c FROM bills WHERE patient_id=? AND status='Unpaid'",
               (pid,), one=True)["c"]
    if unpaid:
        flash(f"{p['name']} has {unpaid} unpaid bill(s). Settle them before deleting.", "error")
        return redirect(url_for("patient_detail", pid=pid))
    db = get_db()
    db.execute("DELETE FROM appointments WHERE patient_id=?", (pid,))
    db.execute("DELETE FROM bills WHERE patient_id=?", (pid,))
    db.execute("DELETE FROM patients WHERE id=?", (pid,))
    db.commit()
    flash("Patient deleted.")
    return redirect(url_for("patients"))


# ---------- Doctors ----------
@app.route("/doctors")
def doctors():
    return render_template("doctors.html", doctors=q("SELECT * FROM doctors ORDER BY name"))


@app.route("/doctors/new", methods=["GET", "POST"])
def doctor_new():
    if request.method == "POST":
        data, err = clean_doctor(request.form)
        if err:
            flash(err, "error")
        else:
            run("INSERT INTO doctors (name, specialty, phone, email, available_days) VALUES (?,?,?,?,?)",
                (data["name"], data["specialty"], data["phone"],
                 data["email"], data["available_days"]))
            flash("Doctor added.")
            return redirect(url_for("doctors"))
    return render_template("doctor_form.html", form=request.form,
                           specialties=SPECIALTIES, other=OTHER)


@app.route("/doctors/<int:did>")
def doctor_detail(did):
    d = q("SELECT * FROM doctors WHERE id=?", (did,), one=True)
    if not d:
        return redirect(url_for("doctors"))
    appts = q("""SELECT a.*, p.name AS patient FROM appointments a
                 JOIN patients p ON p.id=a.patient_id
                 WHERE a.doctor_id=? ORDER BY a.date DESC, a.time DESC""", (did,))
    return render_template("doctor_detail.html", d=d, appts=appts)


@app.route("/doctors/<int:did>/delete", methods=["POST"])
@admin_required
def doctor_delete(did):
    d = q("SELECT name FROM doctors WHERE id=?", (did,), one=True)
    if not d:
        return redirect(url_for("doctors"))
    count = q("SELECT COUNT(*) c FROM appointments WHERE doctor_id=?", (did,), one=True)["c"]
    if count:
        flash(f"{d['name']} has {count} appointment(s) on record and can't be deleted.", "error")
        return redirect(url_for("doctor_detail", did=did))
    run("DELETE FROM doctors WHERE id=?", (did,))
    flash("Doctor deleted.")
    return redirect(url_for("doctors"))


# ---------- Appointments ----------
@app.route("/appointments")
def appointments():
    rows = q("""SELECT a.*, p.name AS patient, d.name AS doctor
                FROM appointments a
                JOIN patients p ON p.id=a.patient_id
                JOIN doctors d ON d.id=a.doctor_id
                ORDER BY a.date DESC, a.time""")
    return render_template("appointments.html", appointments=rows,
                           today=date.today().isoformat())


@app.route("/appointments/new", methods=["GET", "POST"])
def appointment_new():
    form = request.form if request.method == "POST" else request.args
    if request.method == "POST":
        f = request.form
        day = parse_date(f.get("date", ""))
        at = parse_time(f.get("time", ""))
        if not all(f.get(k) for k in ("patient_id", "doctor_id", "date", "time")):
            flash("Choose a patient, doctor, date and time.", "error")
        elif day is None or at is None:
            flash("Enter a valid date and time.", "error")
        elif not valid_future_date(day):
            flash("Pick today or a future date. Appointments can't be in the past.", "error")
        elif not (q("SELECT id FROM patients WHERE id=?", (f["patient_id"],), one=True)
                  and q("SELECT id FROM doctors WHERE id=?", (f["doctor_id"],), one=True)):
            flash("Choose a patient and a doctor from the lists.", "error")
        else:
            clash = q("""SELECT id FROM appointments
                         WHERE doctor_id=? AND date=? AND time=? AND status!='Cancelled'""",
                      (f["doctor_id"], day.isoformat(), at), one=True)
            if clash:
                flash("That doctor is already booked at that time.", "error")
            else:
                run("INSERT INTO appointments (patient_id, doctor_id, date, time, reason) VALUES (?,?,?,?,?)",
                    (f["patient_id"], f["doctor_id"], day.isoformat(), at,
                     squash(f.get("reason"))[:500] or None))
                flash("Appointment booked.")
                return redirect(url_for("appointments"))
    return render_template("appointment_form.html", form=form,
                           patients=q("SELECT id, name FROM patients ORDER BY name"),
                           doctors=q("SELECT id, name, specialty FROM doctors ORDER BY name"))


@app.route("/appointments/<int:aid>/status", methods=["POST"])
def appointment_status(aid):
    status = request.form.get("status")
    if status in ("Scheduled", "Completed", "Cancelled") and q(
            "SELECT id FROM appointments WHERE id=?", (aid,), one=True):
        run("UPDATE appointments SET status=? WHERE id=?", (status, aid))
        flash({"Completed": "Appointment marked as completed.",
               "Cancelled": "Appointment cancelled.",
               "Scheduled": "Appointment rescheduled."}[status])
    return redirect(url_for("appointments"))


# ---------- Billing ----------
@app.route("/billing")
def billing():
    rows = q("""SELECT b.*, p.name AS patient FROM bills b
                JOIN patients p ON p.id=b.patient_id ORDER BY b.id DESC""")
    return render_template("billing.html", bills=rows)


@app.route("/billing/new", methods=["GET", "POST"])
def bill_new():
    form = request.form if request.method == "POST" else request.args
    if request.method == "POST":
        f = request.form
        try:
            amount = round(float(f.get("amount", "")), 2)
            if not math.isfinite(amount) or amount <= 0:
                raise ValueError
        except ValueError:
            amount = None
        if not f.get("patient_id") or not q("SELECT id FROM patients WHERE id=?",
                                            (f["patient_id"],), one=True):
            flash("Choose a patient.", "error")
        elif amount is None:
            flash("Enter an amount greater than zero.", "error")
        else:
            run("INSERT INTO bills (patient_id, description, amount) VALUES (?,?,?)",
                (f["patient_id"], squash(f.get("description"))[:200] or None, amount))
            flash("Bill created.")
            return redirect(url_for("billing"))
    return render_template("bill_form.html", form=form,
                           patients=q("SELECT id, name FROM patients ORDER BY name"))


@app.route("/billing/<int:bid>/pay", methods=["POST"])
def bill_pay(bid):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    cur = get_db().execute(
        "UPDATE bills SET status='Paid', paid_by=?, paid_at=? WHERE id=? AND status='Unpaid'",
        (g.user["username"], now, bid))
    get_db().commit()
    if cur.rowcount:
        flash("Bill marked as paid.")
    else:
        flash("That bill was already paid.", "error")
    return redirect(url_for("billing"))


@app.route("/billing/<int:bid>/unpay", methods=["POST"])
@admin_required
def bill_unpay(bid):
    cur = get_db().execute(
        "UPDATE bills SET status='Unpaid', paid_by=NULL, paid_at=NULL WHERE id=? AND status='Paid'",
        (bid,))
    get_db().commit()
    if cur.rowcount:
        flash("Payment reversed. The bill is unpaid again.")
    return redirect(url_for("billing"))

# ---------- Search ----------
@app.route("/search")
def search():
    term = request.args.get("q", "").strip()
    like = f"%{term}%"
    pts, docs = [], []
    if term:
        pts = q("SELECT * FROM patients WHERE name LIKE ? OR phone LIKE ?", (like, like))
        docs = q("SELECT * FROM doctors WHERE name LIKE ? OR specialty LIKE ?", (like, like))
    return render_template("search.html", term=term, patients=pts, doctors=docs)


init_db()

if __name__ == "__main__":
    # Debug mode is off unless FLASK_DEBUG=1 is set.
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")