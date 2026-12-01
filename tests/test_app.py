"""End-to-end tests for the Doctor Appointment Booking System.

Run:  python -m pytest -q
The suite exercises every one of the 8 workflow steps against an isolated
temporary SQLite database. CSRF is disabled for the functional flow tests
(it has its own dedicated test).
"""

import os
import sqlite3
from datetime import date, timedelta

import pytest

from app import create_app

WEEKDAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------
@pytest.fixture()
def db_path(tmp_path):
    return str(tmp_path / "test_clinic.db")


@pytest.fixture()
def app(db_path):
    application = create_app(testing=True, database=db_path)
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


def connect(db_path):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def register_and_login(client, email="patient@example.com", password="password123"):
    return client.post(
        "/register",
        data={"email": email, "password": password, "confirm_password": password},
    )


def complete_profile(client, name="Aarav Patel"):
    client.post(
        "/register-patient",
        data={
            "full_name": name,
            "age": "32",
            "city": "Bengaluru",
            "gender": "Male",
            "phone": "9876543210",
            "email": "aarav@example.com",
        },
    )


def first_doctor(db_path):
    conn = connect(db_path)
    try:
        return conn.execute("SELECT * FROM doctors ORDER BY id LIMIT 1").fetchone()
    finally:
        conn.close()


def next_date_for(days_csv):
    """Return the next date (today or later) matching one of the given days."""
    allowed = {d.strip() for d in days_csv.split(",")}
    for offset in range(0, 30):
        candidate = date.today() + timedelta(days=offset)
        if WEEKDAY_NAMES[candidate.weekday()] in allowed:
            return candidate.isoformat()
    raise AssertionError("No matching weekday found")


def book_first_doctor(client, db_path, temp_time=None):
    doctor = first_doctor(db_path)
    slot = temp_time or doctor["available_slots"].split(",")[0].strip()
    appt_date = next_date_for(doctor["available_days"])
    return client.post(
        f"/book/{doctor['id']}",
        data={"appt_date": appt_date, "appt_time": slot, "reason": "Checkup"},
    ), doctor, appt_date, slot


def appointment_row(db_path, code=None):
    conn = connect(db_path)
    try:
        if code:
            return conn.execute(
                "SELECT * FROM appointments WHERE appointment_code = ?", (code,)
            ).fetchone()
        return conn.execute(
            "SELECT * FROM appointments ORDER BY id DESC LIMIT 1"
        ).fetchone()
    finally:
        conn.close()


def doctor_application_data(email="doctor@example.com"):
    return {
        "name": "Dr. Test Doctor",
        "specialization": "Cardiology",
        "experience": "6",
        "qualification": "MBBS, MD",
        "fee": "700",
        "available_days": "Mon,Tue,Wed,Thu,Fri,Sat,Sun",
        "available_slots": "09:00",
        "bio": "A test profile for appointment workflow coverage.",
        "city": "Bengaluru",
        "hospital": "Test Medical Center",
        "hospital_address": "10 Health Avenue, Bengaluru",
        "email": email,
        "password": "doctor-password-123",
        "confirm_password": "doctor-password-123",
    }


# ---------------------------------------------------------------------------
# STEP 1 — Auth
# ---------------------------------------------------------------------------
def test_registration_login_logout(client, db_path):
    res = register_and_login(client)
    assert res.status_code in (302, 303)

    # Password must be hashed, never stored in plain text.
    conn = connect(db_path)
    user = conn.execute("SELECT * FROM users").fetchone()
    conn.close()
    assert user["password_hash"] != "password123"
    assert "password123" not in user["password_hash"]

    # Logout then protected page redirects to login.
    client.post("/logout")
    protected = client.get("/dashboard")
    assert protected.status_code == 302
    assert "/login" in protected.headers["Location"]

    # Log back in.
    res = client.post(
        "/login", data={"email": "patient@example.com", "password": "password123"}
    )
    assert res.status_code in (302, 303)


def test_login_rejects_bad_password(client):
    register_and_login(client)
    client.post("/logout")
    res = client.post(
        "/login", data={"email": "patient@example.com", "password": "wrongpass"}
    )
    assert res.status_code == 401


def test_registration_rejects_duplicate_email(client):
    register_and_login(client)
    client.post("/logout")
    res = client.post(
        "/register",
        data={
            "email": "patient@example.com",
            "password": "password123",
            "confirm_password": "password123",
        },
    )
    assert res.status_code == 400


def test_csrf_blocks_post_without_token(db_path):
    application = create_app(testing=False, database=db_path)
    csrf_client = application.test_client()
    res = csrf_client.post(
        "/register",
        data={
            "email": "x@example.com",
            "password": "password123",
            "confirm_password": "password123",
        },
    )
    assert res.status_code == 400
    assert b"CSRF" in res.data


# ---------------------------------------------------------------------------
# STEP 2 & 3 — Profile + registration
# ---------------------------------------------------------------------------
def test_profile_creates_unique_patient_once(client, db_path):
    register_and_login(client)
    complete_profile(client)

    conn = connect(db_path)
    patients = conn.execute("SELECT * FROM patients").fetchall()
    conn.close()
    assert len(patients) == 1
    assert patients[0]["patient_code"].startswith("PAT-")

    # Editing the profile must update, never duplicate the record.
    client.post(
        "/profile",
        data={
            "full_name": "Aarav P. Patel",
            "age": "33",
            "city": "Mumbai",
            "gender": "Male",
            "phone": "9123456780",
            "email": "aarav.new@example.com",
        },
    )
    conn = connect(db_path)
    patients = conn.execute("SELECT * FROM patients").fetchall()
    conn.close()
    assert len(patients) == 1
    assert patients[0]["full_name"] == "Aarav P. Patel"
    assert patients[0]["city"] == "Mumbai"


def test_register_patient_page_and_duplicate_guard(client, db_path):
    register_and_login(client)
    page = client.get("/register-patient")
    assert page.status_code == 200
    assert b"Patient registration" in page.data

    complete_profile(client)
    conn = connect(db_path)
    assert conn.execute("SELECT COUNT(*) AS c FROM patients").fetchone()["c"] == 1
    conn.close()

    # Once registered, the registration page sends the patient to their profile.
    again = client.get("/register-patient")
    assert again.status_code == 302
    assert "/profile" in again.headers["Location"]


def test_profile_validation_rejects_bad_age(client, db_path):
    register_and_login(client)
    res = client.post(
        "/register-patient",
        data={
            "full_name": "A",
            "age": "999",
            "city": "",
            "gender": "Unknown",
            "phone": "12",
            "email": "bad",
        },
    )
    assert res.status_code == 400
    conn = connect(db_path)
    assert conn.execute("SELECT COUNT(*) AS c FROM patients").fetchone()["c"] == 0
    conn.close()


# ---------------------------------------------------------------------------
# STEP 5 & 8 — Doctor search + detail
# ---------------------------------------------------------------------------
def test_doctor_search_and_filter(client):
    register_and_login(client)
    res = client.get("/doctors")
    assert res.status_code == 200
    assert b"Dr. Ananya Rao" in res.data

    res = client.get("/doctors?name=Rao")
    assert b"Dr. Ananya Rao" in res.data
    assert b"Dr. Vikram Sharma" not in res.data

    res = client.get("/doctors?specialization=Dermatology")
    assert b"Dr. Vikram Sharma" in res.data
    assert b"Dr. Ananya Rao" not in res.data

    res = client.get("/doctors/1")
    assert res.status_code == 200
    assert b"availability" in res.data.lower()


# ---------------------------------------------------------------------------
# STEP 4 & 6 — Booking, editing, double-booking, cancelling
# ---------------------------------------------------------------------------
def test_booking_creates_appointment(client, db_path):
    register_and_login(client)
    complete_profile(client)
    res, doctor, appt_date, slot = book_first_doctor(client, db_path)
    assert res.status_code in (302, 303)

    appt = appointment_row(db_path)
    assert appt["appointment_code"].startswith("APT-")
    assert appt["appt_date"] == appt_date
    assert appt["appt_time"] == slot
    assert appt["status"] == "Pending"
    assert appt["payment_status"] == "Unpaid"


def test_double_booking_is_prevented(client, db_path):
    register_and_login(client, "one@example.com")
    complete_profile(client, "Patient One")
    book_first_doctor(client, db_path)

    # Second patient tries the exact same doctor/date/slot.
    second = book_first_doctor(client, db_path)
    assert second[0].status_code == 409

    conn = connect(db_path)
    count = conn.execute("SELECT COUNT(*) AS c FROM appointments").fetchone()["c"]
    conn.close()
    assert count == 1


def test_booking_rejects_unavailable_day(client, db_path):
    register_and_login(client)
    complete_profile(client)
    doctor = first_doctor(db_path)
    allowed = {d.strip() for d in doctor["available_days"].split(",")}
    # Find a date whose weekday the doctor does NOT work on.
    bad_date = None
    for offset in range(0, 14):
        candidate = date.today() + timedelta(days=offset)
        if WEEKDAY_NAMES[candidate.weekday()] not in allowed:
            bad_date = candidate.isoformat()
            break
    assert bad_date is not None
    res = client.post(
        f"/book/{doctor['id']}",
        data={
            "appt_date": bad_date,
            "appt_time": doctor["available_slots"].split(",")[0].strip(),
            "reason": "",
        },
    )
    assert res.status_code == 400


def test_edit_appointment(client, db_path):
    register_and_login(client)
    complete_profile(client)
    book_first_doctor(client, db_path)
    appt = appointment_row(db_path)
    doctor = first_doctor(db_path)

    slots = [s.strip() for s in doctor["available_slots"].split(",")]
    new_slot = slots[1]
    appt_date = next_date_for(doctor["available_days"])
    res = client.post(
        f"/appointments/{appt['id']}/edit",
        data={"appt_date": appt_date, "appt_time": new_slot, "reason": "Follow up"},
    )
    assert res.status_code in (302, 303)

    updated = appointment_row(db_path, appt["appointment_code"])
    assert updated["appt_time"] == new_slot
    assert updated["reason"] == "Follow up"


def test_cancel_appointment_frees_slot(client, db_path):
    register_and_login(client)
    complete_profile(client)
    book_first_doctor(client, db_path)
    appt = appointment_row(db_path)

    res = client.post(f"/appointments/{appt['id']}/cancel")
    assert res.status_code in (302, 303)

    cancelled = appointment_row(db_path, appt["appointment_code"])
    assert cancelled["status"] == "Cancelled"

    # The slot becomes bookable again because cancelled rows are excluded.
    res2, _, _, _ = book_first_doctor(client, db_path)
    assert res2.status_code in (302, 303)


def test_ownership_prevents_cross_patient_access(client, db_path):
    register_and_login(client, "owner@example.com")
    complete_profile(client, "Owner")
    book_first_doctor(client, db_path)
    appt = appointment_row(db_path)

    # A second, separate patient must not reach the first patient's records.
    client2 = client.application.test_client()
    register_and_login(client2, "intruder@example.com")
    complete_profile(client2, "Intruder")

    assert client2.get(f"/appointments/{appt['id']}/edit").status_code == 404
    assert client2.post(f"/appointments/{appt['id']}/cancel").status_code == 404
    assert client2.get(f"/appointments/{appt['id']}/pay").status_code == 404


# ---------------------------------------------------------------------------
# STEP 7 — Payment simulation
# ---------------------------------------------------------------------------
def test_payment_simulation(client, db_path):
    register_and_login(client)
    complete_profile(client)
    book_first_doctor(client, db_path)
    appt = appointment_row(db_path)

    page = client.get(f"/appointments/{appt['id']}/pay")
    assert page.status_code == 200
    assert b"simulat" in page.data.lower()

    res = client.post(
        f"/appointments/{appt['id']}/pay",
        data={"method": "UPI", "confirm_simulation": "yes"},
    )
    assert res.status_code in (302, 303)

    conn = connect(db_path)
    payment = conn.execute("SELECT * FROM payments").fetchone()
    appt_after = conn.execute(
        "SELECT * FROM appointments WHERE id = ?", (appt["id"],)
    ).fetchone()
    conn.close()

    assert payment["method"] == "UPI"
    assert payment["status"] == "Success"
    assert payment["txn_ref"].startswith("TXN-")
    assert payment["amount"] == first_doctor(db_path)["fee"]
    assert appt_after["payment_status"] == "Paid"
    assert appt_after["status"] == "Confirmed"


def test_payment_requires_simulation_confirmation(client, db_path):
    register_and_login(client)
    complete_profile(client)
    book_first_doctor(client, db_path)
    appt = appointment_row(db_path)

    res = client.post(
        f"/appointments/{appt['id']}/pay", data={"method": "Cash"}
    )
    assert res.status_code == 400

    conn = connect(db_path)
    assert conn.execute("SELECT COUNT(*) AS c FROM payments").fetchone()["c"] == 0
    conn.close()


def test_payment_history_page(client, db_path):
    register_and_login(client)
    complete_profile(client)
    book_first_doctor(client, db_path)
    appt = appointment_row(db_path)
    client.post(
        f"/appointments/{appt['id']}/pay",
        data={"method": "Credit Card", "confirm_simulation": "yes"},
    )
    res = client.get("/payments")
    assert res.status_code == 200
    assert b"TXN-" in res.data


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
def test_dashboard_requires_login(client):
    res = client.get("/dashboard")
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]


# ---------------------------------------------------------------------------
# Role-based workflows
# ---------------------------------------------------------------------------
def test_doctor_application_requires_admin_approval(client, db_path):
    page = client.get("/doctor/register")
    assert page.status_code == 200
    response = client.post("/doctor/register", data=doctor_application_data())
    assert response.status_code == 302
    assert "/doctor/login" in response.headers["Location"]

    conn = connect(db_path)
    doctor_id = conn.execute(
        "SELECT id FROM doctors WHERE user_id = (SELECT id FROM users WHERE email = ?)",
        ("doctor@example.com",),
    ).fetchone()["id"]
    conn.close()
    patient_client = client.application.test_client()
    register_and_login(patient_client)
    complete_profile(patient_client)
    assert patient_client.get(f"/book/{doctor_id}").status_code == 404

    doctor_client = client.application.test_client()
    waiting = doctor_client.post(
        "/doctor/login",
        data={"email": "doctor@example.com", "password": "doctor-password-123"},
    )
    assert waiting.status_code == 403

    admin_app = create_app(
        testing=True,
        database=db_path,
        admin_email="admin@example.com",
        admin_password="AdminPassword!2026",
    )
    admin_client = admin_app.test_client()
    login = admin_client.post(
        "/admin/login",
        data={"email": "admin@example.com", "password": "AdminPassword!2026"},
    )
    assert login.status_code == 302
    dashboard = admin_client.get("/admin/dashboard")
    assert dashboard.status_code == 200
    assert b"Dr. Test Doctor" in dashboard.data

    approved = admin_client.post(f"/admin/doctors/{doctor_id}/approve")
    assert approved.status_code == 302
    assert doctor_client.post(
        "/doctor/login",
        data={"email": "doctor@example.com", "password": "doctor-password-123"},
    ).status_code == 302
    assert doctor_client.get("/doctor/dashboard").status_code == 200
    assert doctor_client.get("/doctor/appointments").status_code == 200
    assert "/doctor/dashboard" in doctor_client.get("/dashboard").headers["Location"]


@pytest.mark.parametrize(
    ("decision", "expected_status", "expected_payment"),
    [
        ("approve", "Confirmed", "Paid"),
        ("reject", "Cancelled", "Refunded"),
    ],
)
def test_doctor_can_approve_or_reject_paid_request(
    client, db_path, decision, expected_status, expected_payment
):
    client.post("/doctor/register", data=doctor_application_data())
    admin_app = create_app(
        testing=True,
        database=db_path,
        admin_email="admin@example.com",
        admin_password="AdminPassword!2026",
    )
    admin = admin_app.test_client()
    admin.post(
        "/admin/login",
        data={"email": "admin@example.com", "password": "AdminPassword!2026"},
    )
    conn = connect(db_path)
    doctor_id = conn.execute(
        "SELECT id FROM doctors WHERE user_id = (SELECT id FROM users WHERE email = ?)",
        ("doctor@example.com",),
    ).fetchone()["id"]
    conn.close()
    admin.post(f"/admin/doctors/{doctor_id}/approve")

    doctor_client = client.application.test_client()
    doctor_client.post(
        "/doctor/login",
        data={"email": "doctor@example.com", "password": "doctor-password-123"},
    )

    register_and_login(client)
    complete_profile(client)
    appointment_response = client.post(
        f"/book/{doctor_id}",
        data={
            "appt_date": next_date_for("Mon,Tue,Wed,Thu,Fri,Sat,Sun"),
            "appt_time": "09:00",
            "reason": "Consultation",
        },
    )
    assert appointment_response.status_code == 302
    appointment = appointment_row(db_path)
    payment = client.post(
        f"/appointments/{appointment['id']}/pay",
        data={"method": "UPI", "confirm_simulation": "yes"},
    )
    assert payment.status_code == 302
    assert b"Dr. Test Doctor" in doctor_client.get("/doctor/appointments").data

    decision_response = doctor_client.post(
        f"/doctor/appointments/{appointment['id']}/{decision}"
    )
    assert decision_response.status_code == 302
    updated = appointment_row(db_path, appointment["appointment_code"])
    assert updated["status"] == expected_status
    assert updated["doctor_decision"] == ("Approved" if decision == "approve" else "Rejected")
    assert updated["payment_status"] == expected_payment
    assert client.get("/notifications").status_code == 200
    assert client.post("/notifications/read-all").status_code == 302


def test_hospital_registration_is_private_until_approved(client, db_path):
    assert client.get("/hospitals/register").status_code == 200
    response = client.post(
        "/hospitals/register",
        data={
            "name": "Northside Clinic",
            "contact_name": "Asha Rao",
            "email": "contact@northside.example",
            "phone": "9876543210",
            "address": "25 Clinic Road",
            "city": "Bengaluru",
            "description": "Community care clinic.",
        },
    )
    assert response.status_code == 302
    conn = connect(db_path)
    hospital_id = conn.execute(
        "SELECT id FROM hospitals WHERE name = ?", ("Northside Clinic",)
    ).fetchone()["id"]
    conn.close()
    assert client.get(f"/hospitals/{hospital_id}").status_code == 404

    admin_app = create_app(
        testing=True,
        database=db_path,
        admin_email="admin@example.com",
        admin_password="AdminPassword!2026",
    )
    admin = admin_app.test_client()
    admin.post(
        "/admin/login",
        data={"email": "admin@example.com", "password": "AdminPassword!2026"},
    )
    assert admin.post(f"/admin/hospitals/{hospital_id}/approve").status_code == 302
    hospital_list = client.get("/hospitals")
    assert hospital_list.status_code == 200
    assert b"Northside Clinic" in hospital_list.data
    details = client.get(f"/hospitals/{hospital_id}")
    assert details.status_code == 200
    assert b"Northside Clinic" in details.data


def test_admin_can_reject_provider_applications(client, db_path):
    client.post("/doctor/register", data=doctor_application_data())
    client.post(
        "/hospitals/register",
        data={
            "name": "Unverified Facility",
            "contact_name": "Test Contact",
            "email": "contact@unverified.example",
            "phone": "9876543210",
            "address": "25 Clinic Road",
            "city": "Bengaluru",
            "description": "",
        },
    )
    admin_app = create_app(
        testing=True,
        database=db_path,
        admin_email="admin@example.com",
        admin_password="AdminPassword!2026",
    )
    admin = admin_app.test_client()
    admin.post(
        "/admin/login",
        data={"email": "admin@example.com", "password": "AdminPassword!2026"},
    )
    conn = connect(db_path)
    doctor_id = conn.execute(
        "SELECT id FROM doctors WHERE user_id = (SELECT id FROM users WHERE email = ?)",
        ("doctor@example.com",),
    ).fetchone()["id"]
    hospital_id = conn.execute(
        "SELECT id FROM hospitals WHERE name = ?", ("Unverified Facility",)
    ).fetchone()["id"]
    conn.close()
    assert admin.post(f"/admin/doctors/{doctor_id}/reject").status_code == 302
    assert admin.post(f"/admin/hospitals/{hospital_id}/reject").status_code == 302

    conn = connect(db_path)
    assert conn.execute(
        "SELECT verification_status FROM doctors WHERE id = ?", (doctor_id,)
    ).fetchone()["verification_status"] == "Rejected"
    assert conn.execute(
        "SELECT status FROM hospitals WHERE id = ?", (hospital_id,)
    ).fetchone()["status"] == "Rejected"
    conn.close()
    assert client.get(f"/hospitals/{hospital_id}").status_code == 404


def test_admin_bootstrap_requires_explicit_strong_credentials(db_path):
    with pytest.raises(ValueError, match="at least 12 characters"):
        create_app(
            testing=True,
            database=db_path,
            admin_email="admin@example.com",
            admin_password="short",
        )


def test_existing_schema_migration_preserves_rows(tmp_path):
    legacy_db = str(tmp_path / "legacy.db")
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE patients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            patient_code TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            age INTEGER,
            city TEXT,
            gender TEXT,
            phone TEXT,
            email TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE doctors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            specialization TEXT NOT NULL,
            experience INTEGER NOT NULL DEFAULT 0,
            qualification TEXT NOT NULL DEFAULT '',
            fee REAL NOT NULL DEFAULT 0,
            available_days TEXT NOT NULL DEFAULT '',
            available_slots TEXT NOT NULL DEFAULT '',
            bio TEXT NOT NULL DEFAULT '',
            accent TEXT NOT NULL DEFAULT '#2563eb',
            city TEXT NOT NULL DEFAULT 'Bengaluru',
            hospital TEXT NOT NULL DEFAULT 'MediCare+ Medical Center',
            hospital_address TEXT NOT NULL DEFAULT '123 Healthcare Avenue, Bengaluru'
        );
        CREATE TABLE appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            appointment_code TEXT NOT NULL UNIQUE,
            patient_id INTEGER NOT NULL,
            doctor_id INTEGER NOT NULL,
            appt_date TEXT NOT NULL,
            appt_time TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Pending'
                CHECK (status IN ('Pending', 'Confirmed', 'Completed', 'Cancelled')),
            payment_status TEXT NOT NULL DEFAULT 'Unpaid'
                CHECK (payment_status IN ('Unpaid', 'Paid', 'Refunded')),
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            appointment_id INTEGER NOT NULL,
            method TEXT NOT NULL,
            amount REAL NOT NULL,
            txn_ref TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'Pending',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        INSERT INTO users (id, email, password_hash) VALUES (41, 'legacy@example.com', 'legacy-hash');
        INSERT INTO patients (id, user_id, patient_code, full_name) VALUES (51, 41, 'PAT-LEGACY', 'Legacy Patient');
        INSERT INTO doctors (id, name, specialization) VALUES (61, 'Dr. Legacy', 'General Medicine');
        INSERT INTO appointments
            (id, appointment_code, patient_id, doctor_id, appt_date, appt_time, status)
            VALUES (71, 'APT-LEGACY', 51, 61, '2026-12-10', '09:00', 'Confirmed');
        """
    )
    conn.commit()
    conn.close()

    create_app(testing=True, database=legacy_db)
    conn = connect(legacy_db)
    user = conn.execute("SELECT email, role FROM users WHERE id = 41").fetchone()
    patient = conn.execute("SELECT patient_code FROM patients WHERE id = 51").fetchone()
    doctor = conn.execute(
        "SELECT name, verification_status FROM doctors WHERE id = 61"
    ).fetchone()
    appointment = conn.execute(
        "SELECT appointment_code, doctor_decision FROM appointments WHERE id = 71"
    ).fetchone()
    conn.close()
    assert tuple(user) == ("legacy@example.com", "patient")
    assert patient["patient_code"] == "PAT-LEGACY"
    assert tuple(doctor) == ("Dr. Legacy", "Approved")
    assert tuple(appointment) == ("APT-LEGACY", "Approved")
