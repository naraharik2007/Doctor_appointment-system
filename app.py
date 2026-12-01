"""Doctor Appointment Booking System — Flask application.

Modules implemented here:
  Step 1  Authentication (register / login / logout, hashed passwords, sessions)
  Step 2  Patient profile (view + edit)
  Step 3  Patient registration (unique patient ID, one record per account)
  Step 4  Appointment management (edit / cancel / status / double-booking guard)
  Step 5  Doctor search (by name + specialization filter)
  Step 6  Appointment list for the logged-in patient
  Step 7  Simulated payment workflow
  Step 8  Doctor listing + detail pages
  Provider workflows: doctor verification, appointment decisions, hospital
  review, role-specific dashboards, and notifications

Run with:  python app.py   or   flask --app app run
"""

import functools
import hmac
import os
import secrets
import sqlite3
from datetime import date, datetime

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from database import DATABASE_PATH, close_db, get_db, init_db

WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
PAYMENT_METHODS = ["Cash", "UPI", "Debit Card", "Credit Card"]
GENDERS = ["Male", "Female", "Other", "Prefer not to say"]


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------
def create_app(testing=False, database=None, admin_email=None, admin_password=None):
    app = Flask(__name__, instance_relative_config=False)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-secret-change-me-in-production"),
        DATABASE=database or os.environ.get("DATABASE_PATH", DATABASE_PATH),
        ADMIN_EMAIL=admin_email if admin_email is not None else os.environ.get("ADMIN_EMAIL", ""),
        ADMIN_PASSWORD=admin_password if admin_password is not None else os.environ.get("ADMIN_PASSWORD", ""),
        CSRF_ENABLED=not testing,
        TESTING=testing,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    # Create tables + seed sample doctors automatically on startup.
    init_db(app.config["DATABASE"])
    _provision_admin(app)

    app.teardown_appcontext(close_db)

    register_helpers(app)
    register_csrf(app)
    register_auth_routes(app)
    register_role_auth_routes(app)
    register_patient_routes(app)
    register_doctor_routes(app)
    register_appointment_routes(app)
    register_payment_routes(app)
    register_workflow_routes(app)
    register_error_handlers(app)
    return app


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def register_helpers(app):
    def get_csrf_token():
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    def current_user():
        uid = session.get("user_id")
        if not uid:
            return None
        return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    def current_patient():
        uid = session.get("user_id")
        if not uid:
            return None
        return get_db().execute(
            "SELECT * FROM patients WHERE user_id = ?", (uid,)
        ).fetchone()

    def current_doctor():
        user = current_user()
        if not user or user["role"] != "doctor":
            return None
        return get_db().execute(
            "SELECT * FROM doctors WHERE user_id = ?", (user["id"],)
        ).fetchone()

    def unread_notification_count():
        user = current_user()
        if user is None:
            return 0
        return get_db().execute(
            """SELECT COUNT(*) AS c FROM notifications
               WHERE recipient_user_id = ? AND is_read = 0""",
            (user["id"],),
        ).fetchone()["c"]

    def add_notification(user_id, title, message, target_url=""):
        if user_id is None:
            return
        get_db().execute(
            """INSERT INTO notifications
               (recipient_user_id, title, message, target_url)
               VALUES (?, ?, ?, ?)""",
            (user_id, title, message, target_url),
        )

    def owned_appointment(appointment_id):
        """Fetch an appointment only if it belongs to the logged-in patient."""
        patient = current_patient()
        if not patient:
            abort(403)
        row = get_db().execute(
            """
            SELECT a.*, d.name AS doctor_name, d.specialization, d.fee,
                   d.accent, d.available_days, d.available_slots,
                   d.user_id AS doctor_user_id, p.user_id AS patient_user_id
            FROM appointments a
            JOIN doctors d ON d.id = a.doctor_id
            JOIN patients p ON p.id = a.patient_id
            WHERE a.id = ? AND a.patient_id = ?
            """,
            (appointment_id, patient["id"]),
        ).fetchone()
        if row is None:
            abort(404)
        return row

    def normalize(value):
        return (value or "").strip()

    def validate_booking(doctor, appt_date, appt_time):
        """Validate a requested date/time against the doctor's schedule.

        Returns ``(date_obj, error_message)``. ``date_obj`` is ``None`` when
        the input is invalid.
        """
        if not appt_date or not appt_time:
            return None, "Please choose both a date and a time slot."
        try:
            day = date.fromisoformat(appt_date)
        except ValueError:
            return None, "Please provide a valid appointment date."
        if day < date.today():
            return None, "Appointments cannot be booked in the past."

        allowed_days = {d.strip() for d in doctor["available_days"].split(",") if d.strip()}
        weekday = WEEKDAYS[day.weekday()]
        if weekday not in allowed_days:
            return None, (
                f"{doctor['name']} is not available on {weekday}. "
                f"Available days: {doctor['available_days']}."
            )

        allowed_slots = {s.strip() for s in doctor["available_slots"].split(",") if s.strip()}
        if appt_time not in allowed_slots:
            return None, "That time slot is not offered by this doctor."

        return day, None

    def make_code(prefix, size=6):
        return f"{prefix}-{secrets.token_hex(size // 2).upper()}"

    # Expose helpers to every template.
    app.jinja_env.globals.update(
        get_csrf_token=get_csrf_token,
        current_user=current_user,
        current_patient=current_patient,
        current_doctor=current_doctor,
        unread_notification_count=unread_notification_count,
        WEEKDAYS=WEEKDAYS,
        PAYMENT_METHODS=PAYMENT_METHODS,
        GENDERS=GENDERS,
    )
    app.extensions["helpers"] = {
        "current_patient": current_patient,
        "current_user": current_user,
        "add_notification": add_notification,
        "validate_booking": validate_booking,
        "make_code": make_code,
        "owned_appointment": owned_appointment,
        "normalize": normalize,
    }


def _provision_admin(app):
    email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
    password = app.config.get("ADMIN_PASSWORD") or ""
    if not email and not password:
        return
    if not email or not password:
        raise ValueError("Set both ADMIN_EMAIL and ADMIN_PASSWORD to provision an admin account.")
    if len(password) < 12:
        raise ValueError("ADMIN_PASSWORD must be at least 12 characters long.")

    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        existing = conn.execute(
            "SELECT role FROM users WHERE email = ? COLLATE NOCASE", (email,)
        ).fetchone()
        if existing:
            if existing[0] != "admin":
                raise ValueError("ADMIN_EMAIL is already assigned to a non-admin account.")
            return
        conn.execute(
            "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin')",
            (email, generate_password_hash(password)),
        )
        conn.commit()
    finally:
        conn.close()


def register_csrf(app):
    @app.before_request
    def csrf_protect():
        if request.method != "POST" or not app.config.get("CSRF_ENABLED", True):
            return None
        expected = session.get("_csrf_token")
        provided = request.form.get("csrf_token", "")
        if not expected or not provided or not hmac.compare_digest(expected, provided):
            abort(400, description="Invalid or missing CSRF token. Please refresh and try again.")
        return None


# ---------------------------------------------------------------------------
# STEP 1 — Authentication
# ---------------------------------------------------------------------------
def register_auth_routes(app):
    helpers = lambda: app.extensions["helpers"]

    @app.route("/")
    def index():
        db = get_db()
        doctors = db.execute("SELECT * FROM doctors ORDER BY name LIMIT 4").fetchall()
        specializations = [
            r["specialization"]
            for r in db.execute(
                "SELECT DISTINCT specialization FROM doctors ORDER BY specialization"
            ).fetchall()
        ]
        stats = {
            "doctors": db.execute("SELECT COUNT(*) AS c FROM doctors").fetchone()["c"],
            "patients": db.execute("SELECT COUNT(*) AS c FROM patients").fetchone()["c"],
            "appointments": db.execute("SELECT COUNT(*) AS c FROM appointments").fetchone()["c"],
        }
        return render_template(
            "home.html",
            doctors=doctors,
            specializations=specializations,
            stats=stats,
            active="home",
        )

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if session.get("user_id"):
            user = helpers()["current_user"]()
            return redirect(url_for(_landing_endpoint(user["role"] if user else "patient")))

        if request.method == "POST":
            normalize = helpers()["normalize"]
            email = normalize(request.form.get("email")).lower()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")

            errors = []
            if not email or "@" not in email or "." not in email.split("@")[-1]:
                errors.append("Please enter a valid email address.")
            if len(password) < 8:
                errors.append("Password must be at least 8 characters long.")
            if password != confirm:
                errors.append("Passwords do not match.")

            if not errors:
                db = get_db()
                exists = db.execute(
                    "SELECT 1 FROM users WHERE email = ?", (email,)
                ).fetchone()
                if exists:
                    errors.append("An account with this email already exists.")

            if errors:
                for message in errors:
                    flash(message, "danger")
                return render_template("auth/register.html", email=email), 400

            db = get_db()
            cur = db.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (email, generate_password_hash(password)),
            )
            db.commit()
            session.clear()
            session["user_id"] = cur.lastrowid
            flash("Account created successfully. Please complete your patient registration.", "success")
            return redirect(url_for("register_patient"))

        return render_template("auth/register.html", email="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            user = helpers()["current_user"]()
            return redirect(url_for(_landing_endpoint(user["role"] if user else "patient")))

        if request.method == "POST":
            normalize = helpers()["normalize"]
            email = normalize(request.form.get("email")).lower()
            password = request.form.get("password", "")

            if not email or not password:
                flash("Email and password are required.", "danger")
                return render_template("auth/login.html", email=email), 400

            user = get_db().execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
            if (
                user is None
                or user["role"] != "patient"
                or not check_password_hash(user["password_hash"], password)
            ):
                # Deliberately vague message so accounts cannot be enumerated.
                flash("Invalid email or password.", "danger")
                return render_template("auth/login.html", email=email), 401

            session.clear()
            session["user_id"] = user["id"]
            flash("Welcome back!", "success")

            next_url = request.args.get("next")
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("dashboard"))

        return render_template("auth/login.html", email="")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))


def register_role_auth_routes(app):
    helpers = app.extensions["helpers"]

    @app.route("/doctor/register", methods=["GET", "POST"])
    def doctor_register():
        if session.get("user_id"):
            user = helpers["current_user"]()
            return redirect(url_for(_landing_endpoint(user["role"] if user else "patient")))

        form = {
            key: request.form.get(key, "").strip()
            for key in (
                "name", "specialization", "experience", "qualification", "fee",
                "available_days", "available_slots", "bio", "city", "hospital",
                "hospital_address", "email",
            )
        }
        if request.method == "POST":
            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")
            errors = []
            if len(form["name"]) < 2:
                errors.append("Enter your full name.")
            if not form["specialization"] or not form["qualification"]:
                errors.append("Specialization and qualification are required.")
            try:
                experience = int(form["experience"])
                if not 0 <= experience <= 70:
                    raise ValueError
            except ValueError:
                experience = 0
                errors.append("Experience must be a number from 0 to 70.")
            try:
                fee = float(form["fee"])
                if not 0 < fee <= 1000000:
                    raise ValueError
            except ValueError:
                fee = 0
                errors.append("Enter a valid consultation fee.")
            days = [day.strip() for day in form["available_days"].split(",") if day.strip()]
            if not days or any(day not in WEEKDAYS for day in days):
                errors.append("Available days must use Mon, Tue, Wed, Thu, Fri, Sat, or Sun.")
            slots = [slot.strip() for slot in form["available_slots"].split(",") if slot.strip()]
            if not slots:
                errors.append("Add at least one available time slot.")
            else:
                try:
                    for slot in slots:
                        datetime.strptime(slot, "%H:%M")
                except ValueError:
                    errors.append("Time slots must use 24-hour HH:MM format.")
            if not form["city"] or not form["hospital"] or not form["hospital_address"]:
                errors.append("Hospital name, address, and city are required.")
            email = form["email"].lower()
            if "@" not in email or "." not in email.split("@")[-1]:
                errors.append("Enter a valid email address.")
            if len(password) < 8:
                errors.append("Password must be at least 8 characters long.")
            if password != confirm:
                errors.append("Passwords do not match.")

            db = get_db()
            if not errors and db.execute(
                "SELECT 1 FROM users WHERE email = ? COLLATE NOCASE", (email,)
            ).fetchone():
                errors.append("An account with this email already exists.")

            if errors:
                for message in errors:
                    flash(message, "danger")
                return render_template("doctors/register.html", form=form), 400

            user_cursor = db.execute(
                "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'doctor')",
                (email, generate_password_hash(password)),
            )
            db.execute(
                """INSERT INTO doctors
                   (name, specialization, experience, qualification, fee,
                    available_days, available_slots, bio, city, hospital,
                    hospital_address, user_id, verification_status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending')""",
                (
                    form["name"], form["specialization"], experience, form["qualification"],
                    fee, ",".join(dict.fromkeys(days)), ",".join(dict.fromkeys(slots)), form["bio"],
                    form["city"], form["hospital"], form["hospital_address"],
                    user_cursor.lastrowid,
                ),
            )
            db.commit()
            for admin in db.execute("SELECT id FROM users WHERE role = 'admin'").fetchall():
                helpers["add_notification"](
                    admin["id"], "Doctor application received",
                    f"{form['name']} submitted a profile for verification.",
                    "/admin/dashboard",
                )
            db.commit()
            flash("Application submitted. You can sign in after an administrator verifies your profile.", "success")
            return redirect(url_for("doctor_login"))

        return render_template("doctors/register.html", form=form)

    @app.route("/doctor/login", methods=["GET", "POST"])
    def doctor_login():
        if session.get("user_id"):
            user = helpers["current_user"]()
            return redirect(url_for(_landing_endpoint(user["role"] if user else "patient")))
        email = request.form.get("email", "").strip().lower()
        if request.method == "POST":
            password = request.form.get("password", "")
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)
            ).fetchone()
            if (
                user is None
                or user["role"] != "doctor"
                or not check_password_hash(user["password_hash"], password)
            ):
                flash("Invalid email or password.", "danger")
                return render_template("auth/role_login.html", role="doctor", email=email), 401
            doctor = get_db().execute(
                "SELECT verification_status FROM doctors WHERE user_id = ?", (user["id"],)
            ).fetchone()
            if doctor is None or doctor["verification_status"] != "Approved":
                status = doctor["verification_status"] if doctor else "Pending"
                message = (
                    "Your profile is awaiting administrator verification."
                    if status == "Pending"
                    else "Your profile was not approved. Contact the clinic administrator."
                )
                flash(message, "warning")
                return render_template("auth/role_login.html", role="doctor", email=email), 403
            session.clear()
            session["user_id"] = user["id"]
            flash("Welcome to your doctor workspace.", "success")
            return redirect(url_for("doctor_dashboard"))
        return render_template("auth/role_login.html", role="doctor", email=email)

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if session.get("user_id"):
            user = helpers["current_user"]()
            return redirect(url_for(_landing_endpoint(user["role"] if user else "patient")))
        email = request.form.get("email", "").strip().lower()
        if request.method == "POST":
            password = request.form.get("password", "")
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)
            ).fetchone()
            if (
                user is None
                or user["role"] != "admin"
                or not check_password_hash(user["password_hash"], password)
            ):
                flash("Invalid email or password.", "danger")
                return render_template(
                    "auth/role_login.html", role="admin", email=email,
                    admin_configured=bool(app.config.get("ADMIN_EMAIL")),
                ), 401
            session.clear()
            session["user_id"] = user["id"]
            flash("Signed in to the administrator workspace.", "success")
            return redirect(url_for("admin_dashboard"))
        return render_template(
            "auth/role_login.html", role="admin", email=email,
            admin_configured=bool(app.config.get("ADMIN_EMAIL")),
        )


# ---------------------------------------------------------------------------
# STEP 2 & 3 — Patient profile + patient registration
# ---------------------------------------------------------------------------
def register_patient_routes(app):
    helpers = app.extensions["helpers"]
    login_required = _make_login_required(app)

    @app.route("/dashboard")
    @login_required
    def dashboard():
        patient = helpers["current_patient"]()
        db = get_db()
        stats = {"appointments": 0, "upcoming": 0, "paid": 0.0, "doctors": 0}
        recent = []
        if patient:
            stats["appointments"] = db.execute(
                "SELECT COUNT(*) AS c FROM appointments WHERE patient_id = ?",
                (patient["id"],),
            ).fetchone()["c"]
            stats["upcoming"] = db.execute(
                """SELECT COUNT(*) AS c FROM appointments
                   WHERE patient_id = ? AND status != 'Cancelled' AND appt_date >= ?""",
                (patient["id"], date.today().isoformat()),
            ).fetchone()["c"]
            stats["paid"] = db.execute(
                """SELECT COALESCE(SUM(amount), 0) AS s FROM payments p
                   JOIN appointments a ON a.id = p.appointment_id
                   WHERE a.patient_id = ? AND p.status = 'Success'""",
                (patient["id"],),
            ).fetchone()["s"]
            recent = db.execute(
                """SELECT a.*, d.name AS doctor_name, d.specialization, d.accent
                   FROM appointments a JOIN doctors d ON d.id = a.doctor_id
                   WHERE a.patient_id = ?
                   ORDER BY a.appt_date DESC, a.appt_time DESC LIMIT 5""",
                (patient["id"],),
            ).fetchall()
        stats["doctors"] = db.execute("SELECT COUNT(*) AS c FROM doctors").fetchone()["c"]
        return render_template(
            "dashboard.html", patient=patient, stats=stats, recent=recent, active="dashboard"
        )

    def patient_form(patient, user, registration):
        """Shared handler for patient registration and profile editing."""
        if request.method == "POST":
            normalize = helpers["normalize"]
            data = {
                "full_name": normalize(request.form.get("full_name")),
                "age": normalize(request.form.get("age")),
                "city": normalize(request.form.get("city")),
                "gender": normalize(request.form.get("gender")),
                "phone": normalize(request.form.get("phone")),
                "email": normalize(request.form.get("email")).lower(),
            }

            errors = []
            if len(data["full_name"]) < 2:
                errors.append("Full name must be at least 2 characters.")
            if not data["age"].isdigit() or not (1 <= int(data["age"]) <= 120):
                errors.append("Age must be a number between 1 and 120.")
            if not data["city"]:
                errors.append("City is required.")
            if data["gender"] not in GENDERS:
                errors.append("Please select a valid gender.")
            phone_digits = "".join(ch for ch in data["phone"] if ch.isdigit())
            if len(phone_digits) < 7:
                errors.append("Please enter a valid phone number.")
            if "@" not in data["email"] or "." not in data["email"].split("@")[-1]:
                errors.append("Please enter a valid email address.")

            if errors:
                for message in errors:
                    flash(message, "danger")
                return render_template(
                    "profile.html", patient=patient, user=user, form=data,
                    registration=registration, active="profile",
                ), 400

            db = get_db()
            if patient is None:
                # STEP 3: patient registration. A unique patient code is
                # generated; the UNIQUE user_id column guarantees exactly one
                # patient record per account, so duplicates cannot be created.
                for _ in range(5):
                    code = helpers["make_code"]("PAT")
                    try:
                        cur = db.execute(
                            """INSERT INTO patients
                               (user_id, patient_code, full_name, age, city, gender, phone, email)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                            (
                                user["id"], code, data["full_name"], int(data["age"]),
                                data["city"], data["gender"], data["phone"], data["email"],
                            ),
                        )
                        db.commit()
                        patient = db.execute(
                            "SELECT * FROM patients WHERE id = ?", (cur.lastrowid,)
                        ).fetchone()
                        break
                    except sqlite3.IntegrityError:
                        db.rollback()
                        continue
                else:
                    flash("Could not generate a unique patient ID. Please retry.", "danger")
                    return render_template(
                        "profile.html", patient=None, user=user, form=data,
                        registration=True, active="profile",
                    ), 500
                flash(
                    f"Registration successful! Your patient ID is {patient['patient_code']}.",
                    "success",
                )
                return redirect(url_for("profile"))

            db.execute(
                """UPDATE patients SET full_name = ?, age = ?, city = ?, gender = ?,
                       phone = ?, email = ?, updated_at = datetime('now')
                   WHERE id = ?""",
                (
                    data["full_name"], int(data["age"]), data["city"], data["gender"],
                    data["phone"], data["email"], patient["id"],
                ),
            )
            db.commit()
            flash("Profile updated successfully.", "success")
            return redirect(url_for("profile"))

        return render_template(
            "profile.html", patient=patient, user=user, form=None,
            registration=registration, active="profile",
        )

    @app.route("/register-patient", methods=["GET", "POST"])
    @login_required
    def register_patient():
        patient = helpers["current_patient"]()
        if patient is not None:
            flash("You are already registered as a patient.", "info")
            return redirect(url_for("profile"))
        return patient_form(None, helpers["current_user"](), registration=True)

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        return patient_form(
            helpers["current_patient"](), helpers["current_user"](), registration=False
        )


def _landing_endpoint(role):
    return {
        "doctor": "doctor_dashboard",
        "admin": "admin_dashboard",
    }.get(role, "dashboard")


def _make_login_required(app, role="patient"):
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            user = app.extensions["helpers"]["current_user"]()
            if user is None:
                flash("Please log in to continue.", "warning")
                endpoint = {
                    "doctor": "doctor_login",
                    "admin": "admin_login",
                }.get(role, "login")
                return redirect(url_for(endpoint, next=request.path))
            if role is not None and user["role"] != role:
                flash("You do not have access to that workspace.", "warning")
                return redirect(url_for(_landing_endpoint(user["role"])))
            return view(*args, **kwargs)

        return wrapped

    return decorator


# ---------------------------------------------------------------------------
# STEP 5 & 8 — Doctor search, listing and detail
# ---------------------------------------------------------------------------
def register_doctor_routes(app):
    helpers = app.extensions["helpers"]
    login_required = _make_login_required(app)

    @app.route("/doctors")
    @login_required
    def doctors():
        name = request.args.get("name", "").strip()
        specialization = request.args.get("specialization", "").strip()
        city = request.args.get("city", "").strip()

        query = "SELECT * FROM doctors WHERE verification_status = 'Approved'"
        params = []
        if name:
            query += " AND name LIKE ?"
            params.append(f"%{name}%")
        if specialization:
            query += " AND specialization = ?"
            params.append(specialization)
        if city:
            query += " AND city = ?"
            params.append(city)
        query += " ORDER BY name"
        rows = get_db().execute(query, params).fetchall()

        db = get_db()
        specializations = [
            r["specialization"]
            for r in db.execute(
                "SELECT DISTINCT specialization FROM doctors ORDER BY specialization"
            ).fetchall()
        ]
        cities = [
            r["city"]
            for r in db.execute(
                "SELECT DISTINCT city FROM doctors ORDER BY city"
            ).fetchall()
        ]
        return render_template(
            "doctors/list.html",
            doctors=rows,
            specializations=specializations,
            cities=cities,
            name=name,
            specialization=specialization,
            city=city,
            active="doctors",
        )

    @app.route("/doctors/<int:doctor_id>")
    @login_required
    def doctor_detail(doctor_id):
        doctor = get_db().execute(
            """SELECT * FROM doctors
               WHERE id = ? AND verification_status = 'Approved'""",
            (doctor_id,),
        ).fetchone()
        if doctor is None:
            abort(404)
        return render_template(
            "doctors/detail.html", doctor=doctor, active="doctors"
        )


# ---------------------------------------------------------------------------
# STEP 4 & 6 — Appointment booking, editing, cancelling and viewing
# ---------------------------------------------------------------------------
def register_appointment_routes(app):
    helpers = app.extensions["helpers"]
    login_required = _make_login_required(app)

    @app.route("/appointments")
    @login_required
    def appointments():
        patient = helpers["current_patient"]()
        rows = []
        if patient:
            rows = get_db().execute(
                """SELECT a.*, d.name AS doctor_name, d.specialization, d.accent
                   FROM appointments a JOIN doctors d ON d.id = a.doctor_id
                   WHERE a.patient_id = ?
                   ORDER BY a.appt_date DESC, a.appt_time DESC""",
                (patient["id"],),
            ).fetchall()
        return render_template(
            "appointments/list.html", appointments=rows, patient=patient, active="appointments"
        )

    @app.route("/book/<int:doctor_id>", methods=["GET", "POST"])
    @login_required
    def book(doctor_id):
        patient = helpers["current_patient"]()
        if patient is None:
            flash("Please complete your patient registration before booking.", "warning")
            return redirect(url_for("register_patient"))

        doctor = get_db().execute(
            """SELECT * FROM doctors
               WHERE id = ? AND verification_status = 'Approved'""",
            (doctor_id,),
        ).fetchone()
        if doctor is None:
            abort(404)

        slots = [s.strip() for s in doctor["available_slots"].split(",") if s.strip()]

        if request.method == "POST":
            appt_date = helpers["normalize"](request.form.get("appt_date"))
            appt_time = helpers["normalize"](request.form.get("appt_time"))
            reason = helpers["normalize"](request.form.get("reason"))[:500]

            _, error = helpers["validate_booking"](doctor, appt_date, appt_time)
            if error:
                flash(error, "danger")
                return render_template(
                    "appointments/book.html", doctor=doctor, slots=slots,
                    appt_date=appt_date, appt_time=appt_time, reason=reason,
                ), 400

            db = get_db()
            try:
                cur = db.execute(
                    """INSERT INTO appointments
                       (appointment_code, patient_id, doctor_id, appt_date,
                        appt_time, reason, status, payment_status, doctor_decision)
                       VALUES (?, ?, ?, ?, ?, ?, 'Pending', 'Unpaid', 'Pending')""",
                    (
                        helpers["make_code"]("APT"), patient["id"], doctor["id"],
                        appt_date, appt_time, reason,
                    ),
                )
                helpers["add_notification"](
                    doctor["user_id"], "New appointment request",
                    f"{patient['full_name']} requested {appt_date} at {appt_time}.",
                    "/doctor/appointments",
                )
                helpers["add_notification"](
                    patient["user_id"], "Appointment request received",
                    f"Your request to see {doctor['name']} is awaiting the doctor's response.",
                    "/appointments",
                )
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                flash(
                    "That time slot was just booked by someone else. "
                    "Please choose another slot.",
                    "danger",
                )
                return render_template(
                    "appointments/book.html", doctor=doctor, slots=slots,
                    appt_date=appt_date, appt_time=appt_time, reason=reason,
                ), 409

            appt = db.execute(
                "SELECT * FROM appointments WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            flash(
                f"Appointment {appt['appointment_code']} booked successfully. "
                "Please complete payment.",
                "success",
            )
            return redirect(url_for("pay", appointment_id=appt["id"]))

        return render_template(
            "appointments/book.html", doctor=doctor, slots=slots,
            appt_date="", appt_time="", reason="",
        )

    @app.route("/appointments/<int:appointment_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_appointment(appointment_id):
        appt = helpers["owned_appointment"](appointment_id)
        if appt["status"] == "Cancelled":
            flash("Cancelled appointments cannot be edited.", "warning")
            return redirect(url_for("appointments"))

        doctor = get_db().execute(
            "SELECT * FROM doctors WHERE id = ?", (appt["doctor_id"],)
        ).fetchone()
        slots = [s.strip() for s in doctor["available_slots"].split(",") if s.strip()]

        if request.method == "POST":
            appt_date = helpers["normalize"](request.form.get("appt_date"))
            appt_time = helpers["normalize"](request.form.get("appt_time"))
            reason = helpers["normalize"](request.form.get("reason"))[:500]

            _, error = helpers["validate_booking"](doctor, appt_date, appt_time)
            if error:
                flash(error, "danger")
                return render_template(
                    "appointments/edit.html", appointment=appt, doctor=doctor,
                    slots=slots, appt_date=appt_date, appt_time=appt_time,
                    reason=reason,
                ), 400

            db = get_db()
            try:
                db.execute(
                    """UPDATE appointments SET appt_date = ?, appt_time = ?, reason = ?,
                           doctor_decision = 'Pending',
                           updated_at = datetime('now')
                       WHERE id = ? AND patient_id = ?""",
                    (appt_date, appt_time, reason, appt["id"], appt["patient_id"]),
                )
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                flash(
                    "That slot is already taken for the selected doctor. "
                    "Please choose another time.",
                    "danger",
                )
                return render_template(
                    "appointments/edit.html", appointment=appt, doctor=doctor,
                    slots=slots, appt_date=appt_date, appt_time=appt_time,
                    reason=reason,
                ), 409

            helpers["add_notification"](
                doctor["user_id"], "Appointment rescheduled",
                f"{appt['appointment_code']} was rescheduled to {appt_date} at {appt_time}.",
                "/doctor/appointments",
            )
            db.commit()
            flash("Appointment updated successfully.", "success")
            return redirect(url_for("appointments"))

        return render_template(
            "appointments/edit.html", appointment=appt, doctor=doctor,
            slots=slots, appt_date=appt["appt_date"], appt_time=appt["appt_time"],
            reason=appt["reason"],
        )

    @app.route("/appointments/<int:appointment_id>/cancel", methods=["POST"])
    @login_required
    def cancel_appointment(appointment_id):
        appt = helpers["owned_appointment"](appointment_id)
        if appt["status"] == "Cancelled":
            flash("This appointment is already cancelled.", "info")
            return redirect(url_for("appointments"))

        db = get_db()
        db.execute(
            """UPDATE appointments SET status = 'Cancelled', updated_at = datetime('now')
               WHERE id = ? AND patient_id = ?""",
            (appt["id"], appt["patient_id"]),
        )
        helpers["add_notification"](
            appt["doctor_user_id"],
            "Appointment cancelled",
            f"{appt['appointment_code']} was cancelled by the patient.",
            "/doctor/appointments",
        )
        # If it had been paid, mark the simulated payment as refunded.
        if appt["payment_status"] == "Paid":
            db.execute(
                "UPDATE appointments SET payment_status = 'Refunded' WHERE id = ?",
                (appt["id"],),
            )
            db.execute(
                "UPDATE payments SET status = 'Refunded' WHERE appointment_id = ?",
                (appt["id"],),
            )
        db.commit()
        flash(f"Appointment {appt['appointment_code']} has been cancelled.", "success")
        return redirect(url_for("appointments"))


# ---------------------------------------------------------------------------
# STEP 7 — Simulated payment workflow
# ---------------------------------------------------------------------------
def register_payment_routes(app):
    helpers = app.extensions["helpers"]
    login_required = _make_login_required(app)

    @app.route("/appointments/<int:appointment_id>/pay", methods=["GET", "POST"])
    @login_required
    def pay(appointment_id):
        appt = helpers["owned_appointment"](appointment_id)
        if appt["status"] == "Cancelled":
            flash("You cannot pay for a cancelled appointment.", "warning")
            return redirect(url_for("appointments"))
        if appt["payment_status"] == "Paid":
            flash("This appointment has already been paid.", "info")
            return redirect(url_for("appointments"))

        existing = get_db().execute(
            "SELECT * FROM payments WHERE appointment_id = ? ORDER BY id DESC LIMIT 1",
            (appt["id"],),
        ).fetchone()

        if request.method == "POST":
            method = helpers["normalize"](request.form.get("method"))
            confirm = request.form.get("confirm_simulation")

            if method not in PAYMENT_METHODS:
                flash("Please select a valid payment method.", "danger")
                return render_template(
                    "payments/pay.html", appointment=appt, methods=PAYMENT_METHODS,
                    existing=existing,
                ), 400
            if confirm != "yes":
                flash(
                    "Please confirm that you understand this is a simulated payment.",
                    "warning",
                )
                return render_template(
                    "payments/pay.html", appointment=appt, methods=PAYMENT_METHODS,
                    existing=existing,
                ), 400

            db = get_db()
            txn_ref = helpers["make_code"]("TXN")
            db.execute(
                """INSERT INTO payments (appointment_id, method, amount, txn_ref, status)
                   VALUES (?, ?, ?, ?, 'Success')""",
                (appt["id"], method, appt["fee"], txn_ref),
            )
            db.execute(
                """UPDATE appointments SET payment_status = 'Paid', status = 'Confirmed',
                       updated_at = datetime('now') WHERE id = ?""",
                (appt["id"],),
            )
            helpers["add_notification"](
                appt["patient_user_id"], "Payment simulated successfully",
                f"Payment for {appt['appointment_code']} was recorded in the demo.",
                "/payments",
            )
            db.commit()
            flash(
                f"Simulated {method} payment successful. Transaction ref: {txn_ref}.",
                "success",
            )
            return redirect(url_for("appointments"))

        return render_template(
            "payments/pay.html", appointment=appt, methods=PAYMENT_METHODS,
            existing=existing,
        )

    @app.route("/payments")
    @login_required
    def payments():
        patient = helpers["current_patient"]()
        rows = []
        if patient:
            rows = get_db().execute(
                """SELECT p.*, a.appointment_code, a.appt_date, a.appt_time,
                          d.name AS doctor_name
                   FROM payments p
                   JOIN appointments a ON a.id = p.appointment_id
                   JOIN doctors d ON d.id = a.doctor_id
                   WHERE a.patient_id = ?
                   ORDER BY p.id DESC""",
                (patient["id"],),
            ).fetchall()
        return render_template(
            "payments/history.html", payments=rows, patient=patient, active="payments"
        )


def register_workflow_routes(app):
    helpers = app.extensions["helpers"]
    doctor_required = _make_login_required(app, role="doctor")
    admin_required = _make_login_required(app, role="admin")
    authenticated_required = _make_login_required(app, role=None)

    @app.route("/doctor/dashboard")
    @doctor_required
    def doctor_dashboard():
        db = get_db()
        user = helpers["current_user"]()
        doctor = db.execute(
            "SELECT * FROM doctors WHERE user_id = ?", (user["id"],)
        ).fetchone()
        if doctor is None or doctor["verification_status"] != "Approved":
            abort(403)
        stats = {
            "requests": db.execute(
                """SELECT COUNT(*) AS c FROM appointments
                   WHERE doctor_id = ? AND doctor_decision = 'Pending'
                     AND status != 'Cancelled'""",
                (doctor["id"],),
            ).fetchone()["c"],
            "upcoming": db.execute(
                """SELECT COUNT(*) AS c FROM appointments
                   WHERE doctor_id = ? AND doctor_decision = 'Approved'
                     AND status = 'Confirmed' AND appt_date >= ?""",
                (doctor["id"], date.today().isoformat()),
            ).fetchone()["c"],
        }
        recent = db.execute(
            """SELECT a.*, p.full_name AS patient_name
               FROM appointments a JOIN patients p ON p.id = a.patient_id
               WHERE a.doctor_id = ?
               ORDER BY a.created_at DESC LIMIT 6""",
            (doctor["id"],),
        ).fetchall()
        return render_template(
            "doctors/dashboard.html", doctor=doctor, stats=stats,
            recent=recent, active="doctor-dashboard",
        )

    @app.route("/doctor/appointments")
    @doctor_required
    def doctor_appointments():
        db = get_db()
        user = helpers["current_user"]()
        doctor = db.execute(
            "SELECT * FROM doctors WHERE user_id = ?", (user["id"],)
        ).fetchone()
        if doctor is None or doctor["verification_status"] != "Approved":
            abort(403)
        rows = db.execute(
            """SELECT a.*, p.full_name AS patient_name, p.phone AS patient_phone,
                      p.patient_code
               FROM appointments a JOIN patients p ON p.id = a.patient_id
               WHERE a.doctor_id = ?
               ORDER BY CASE a.doctor_decision WHEN 'Pending' THEN 0 ELSE 1 END,
                        a.appt_date, a.appt_time""",
            (doctor["id"],),
        ).fetchall()
        return render_template(
            "doctors/appointments.html", doctor=doctor,
            appointments=rows, active="doctor-appointments",
        )

    @app.route("/doctor/appointments/<int:appointment_id>/<decision>", methods=["POST"])
    @doctor_required
    def doctor_appointment_decision(appointment_id, decision):
        if decision not in ("approve", "reject"):
            abort(404)
        db = get_db()
        user = helpers["current_user"]()
        appt = db.execute(
            """SELECT a.*, p.user_id AS patient_user_id
               FROM appointments a
               JOIN doctors d ON d.id = a.doctor_id
               JOIN patients p ON p.id = a.patient_id
               WHERE a.id = ? AND d.user_id = ?""",
            (appointment_id, user["id"]),
        ).fetchone()
        if appt is None:
            abort(404)
        if appt["doctor_decision"] != "Pending" or appt["status"] in ("Cancelled", "Completed"):
            flash("This appointment request has already been processed.", "info")
            return redirect(url_for("doctor_appointments"))

        rejected = decision == "reject"
        db.execute(
            """UPDATE appointments
               SET doctor_decision = ?, status = CASE WHEN ? THEN 'Cancelled' ELSE status END,
                   payment_status = CASE
                       WHEN ? AND payment_status = 'Paid' THEN 'Refunded'
                       ELSE payment_status
                   END,
                   updated_at = datetime('now')
               WHERE id = ?""",
            ("Rejected" if rejected else "Approved", int(rejected), int(rejected), appointment_id),
        )
        if rejected and appt["payment_status"] == "Paid":
            db.execute(
                "UPDATE payments SET status = 'Refunded' WHERE appointment_id = ?",
                (appointment_id,),
            )
        helpers["add_notification"](
            appt["patient_user_id"],
            "Appointment request declined" if rejected else "Appointment confirmed by doctor",
            (
                f"Your request {appt['appointment_code']} was declined. "
                "Any demo payment has been marked refunded."
                if rejected else
                f"Your doctor approved appointment {appt['appointment_code']}."
            ),
            "/appointments",
        )
        db.commit()
        flash(
            "Appointment request declined." if rejected else "Appointment request approved.",
            "success",
        )
        return redirect(url_for("doctor_appointments"))

    @app.route("/admin/dashboard")
    @admin_required
    def admin_dashboard():
        db = get_db()
        pending_doctors = db.execute(
            """SELECT d.*, u.email FROM doctors d
               JOIN users u ON u.id = d.user_id
               WHERE d.verification_status = 'Pending'
               ORDER BY d.id""",
        ).fetchall()
        pending_hospitals = db.execute(
            "SELECT * FROM hospitals WHERE status = 'Pending' ORDER BY created_at",
        ).fetchall()
        stats = {
            "doctors": db.execute("SELECT COUNT(*) AS c FROM doctors").fetchone()["c"],
            "pending_doctors": len(pending_doctors),
            "pending_hospitals": len(pending_hospitals),
            "appointments": db.execute("SELECT COUNT(*) AS c FROM appointments").fetchone()["c"],
        }
        return render_template(
            "admin/dashboard.html", stats=stats,
            pending_doctors=pending_doctors,
            pending_hospitals=pending_hospitals,
            active="admin-dashboard",
        )

    @app.route("/admin/doctors/<int:doctor_id>/<action>", methods=["POST"])
    @admin_required
    def admin_doctor_review(doctor_id, action):
        if action not in ("approve", "reject"):
            abort(404)
        db = get_db()
        doctor = db.execute(
            """SELECT d.*, u.id AS account_user_id FROM doctors d
               JOIN users u ON u.id = d.user_id WHERE d.id = ?""",
            (doctor_id,),
        ).fetchone()
        if doctor is None:
            abort(404)
        if doctor["verification_status"] != "Pending":
            flash("This doctor application has already been reviewed.", "info")
            return redirect(url_for("admin_dashboard"))
        status = "Approved" if action == "approve" else "Rejected"
        db.execute(
            "UPDATE doctors SET verification_status = ? WHERE id = ?",
            (status, doctor_id),
        )
        helpers["add_notification"](
            doctor["account_user_id"],
            "Doctor profile approved" if status == "Approved" else "Doctor profile not approved",
            (
                "Your doctor profile is verified and can now receive appointments."
                if status == "Approved" else
                "Your application was not approved. Please contact the clinic administrator."
            ),
            "/doctor/login",
        )
        db.commit()
        flash(f"{doctor['name']}'s profile was {status.lower()}.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/hospitals/register", methods=["GET", "POST"])
    def hospital_register():
        form = {
            key: request.form.get(key, "").strip()
            for key in ("name", "contact_name", "email", "phone", "address", "city", "description")
        }
        if request.method == "POST":
            errors = []
            if len(form["name"]) < 2:
                errors.append("Enter the hospital or clinic name.")
            if len(form["contact_name"]) < 2:
                errors.append("Enter a contact person's name.")
            if "@" not in form["email"] or "." not in form["email"].split("@")[-1]:
                errors.append("Enter a valid contact email.")
            if len("".join(ch for ch in form["phone"] if ch.isdigit())) < 7:
                errors.append("Enter a valid contact phone number.")
            if not form["address"] or not form["city"]:
                errors.append("Address and city are required.")
            if errors:
                for message in errors:
                    flash(message, "danger")
                return render_template("hospitals/register.html", form=form), 400

            db = get_db()
            db.execute(
                """INSERT INTO hospitals
                   (name, contact_name, email, phone, address, city, description)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                tuple(form[key] for key in (
                    "name", "contact_name", "email", "phone", "address", "city", "description"
                )),
            )
            for admin in db.execute("SELECT id FROM users WHERE role = 'admin'").fetchall():
                helpers["add_notification"](
                    admin["id"], "Hospital application received",
                    f"{form['name']} submitted a facility profile for review.",
                    "/admin/dashboard",
                )
            db.commit()
            flash("Hospital details submitted for administrator review.", "success")
            return redirect(url_for("hospital_register"))
        return render_template("hospitals/register.html", form=form)

    @app.route("/hospitals/<int:hospital_id>")
    def hospital_detail(hospital_id):
        hospital = get_db().execute(
            "SELECT * FROM hospitals WHERE id = ? AND status = 'Approved'",
            (hospital_id,),
        ).fetchone()
        if hospital is None:
            abort(404)
        return render_template("hospitals/detail.html", hospital=hospital)

    @app.route("/hospitals")
    def hospitals():
        rows = get_db().execute(
            """SELECT id, name, address, city, description
               FROM hospitals WHERE status = 'Approved' ORDER BY name"""
        ).fetchall()
        return render_template("hospitals/list.html", hospitals=rows)

    @app.route("/admin/hospitals/<int:hospital_id>/<action>", methods=["POST"])
    @admin_required
    def admin_hospital_review(hospital_id, action):
        if action not in ("approve", "reject"):
            abort(404)
        db = get_db()
        hospital = db.execute(
            "SELECT * FROM hospitals WHERE id = ?", (hospital_id,)
        ).fetchone()
        if hospital is None:
            abort(404)
        if hospital["status"] != "Pending":
            flash("This hospital application has already been reviewed.", "info")
            return redirect(url_for("admin_dashboard"))
        status = "Approved" if action == "approve" else "Rejected"
        db.execute(
            "UPDATE hospitals SET status = ?, reviewed_at = datetime('now') WHERE id = ?",
            (status, hospital_id),
        )
        db.commit()
        flash(f"{hospital['name']} was {status.lower()}.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/notifications")
    @authenticated_required
    def notifications():
        user = helpers["current_user"]()
        rows = get_db().execute(
            """SELECT * FROM notifications WHERE recipient_user_id = ?
               ORDER BY is_read, created_at DESC""",
            (user["id"],),
        ).fetchall()
        return render_template(
            "notifications.html", notifications=rows, active="notifications"
        )

    @app.route("/notifications/<int:notification_id>/read", methods=["POST"])
    @authenticated_required
    def mark_notification_read(notification_id):
        user = helpers["current_user"]()
        db = get_db()
        db.execute(
            """UPDATE notifications SET is_read = 1
               WHERE id = ? AND recipient_user_id = ?""",
            (notification_id, user["id"]),
        )
        db.commit()
        return redirect(url_for("notifications"))

    @app.route("/notifications/read-all", methods=["POST"])
    @authenticated_required
    def mark_all_notifications_read():
        user = helpers["current_user"]()
        db = get_db()
        db.execute(
            "UPDATE notifications SET is_read = 1 WHERE recipient_user_id = ?",
            (user["id"],),
        )
        db.commit()
        flash("All notifications marked as read.", "success")
        return redirect(url_for("notifications"))


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------
def register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(error):
        return render_template(
            "error.html", code=400,
            message=getattr(error, "description", "Bad request."),
        ), 400

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template(
            "error.html", code=403,
            message="You do not have permission to access this record.",
        ), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "error.html", code=404, message="The page or record was not found.",
        ), 404

    @app.errorhandler(500)
    def server_error(_error):
        return render_template(
            "error.html", code=500,
            message="Something went wrong on our side. Please try again.",
        ), 500


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
