import os
import sqlite3
import uuid
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, abort, send_file
)

from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


# ==================================================
# CONFIGURATION
# ==================================================

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "hirvella.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

ALLOWED_EXTENSIONS = {"pdf", "doc", "docx"}

app = Flask(__name__)
app.secret_key = "hirvella_development_secret_key"

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ==================================================
# DATABASE CONNECTION
# ==================================================

def get_db_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def create_tables():

    with get_db_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL COLLATE NOCASE,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recruiter_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                company TEXT NOT NULL,
                location TEXT NOT NULL,
                job_type TEXT NOT NULL,
                salary TEXT,
                description TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (recruiter_id) REFERENCES users(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id INTEGER NOT NULL,
                applicant_id INTEGER NOT NULL,
                resume_filename TEXT NOT NULL,
                cover_letter TEXT,
                status TEXT DEFAULT 'Submitted',
                applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(job_id, applicant_id),
                FOREIGN KEY (job_id) REFERENCES jobs(id),
                FOREIGN KEY (applicant_id) REFERENCES users(id)
            )
        """)

        # New table for job seeker profiles.
        # Existing users, jobs and applications are preserved.

        connection.execute("""
            CREATE TABLE IF NOT EXISTS job_seeker_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                phone TEXT,
                location TEXT,
                university TEXT,
                degree TEXT,
                branch TEXT,
                graduation_year TEXT,
                skills TEXT,
                certifications TEXT,
                internships TEXT,
                previous_jobs TEXT,
                projects TEXT,
                other_details TEXT,
                resume_filename TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)


# ==================================================
# AUTHENTICATION HELPERS
# ==================================================

def login_required(view):

    @wraps(view)
    def wrapped_view(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped_view


def role_required(role):

    def decorator(view):

        @wraps(view)
        def wrapped_view(*args, **kwargs):

            if "user_id" not in session:
                flash("Please log in to continue.", "error")
                return redirect(url_for("login"))

            if session.get("user_role") != role:
                abort(403)

            return view(*args, **kwargs)

        return wrapped_view

    return decorator


# ==================================================
# FILE HELPERS
# ==================================================

def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def save_uploaded_resume(uploaded_file, user_id):

    if not uploaded_file or not uploaded_file.filename:
        return None

    if not allowed_file(uploaded_file.filename):
        raise ValueError("Please upload a PDF, DOC or DOCX file.")

    safe_name = secure_filename(uploaded_file.filename)

    if not safe_name:
        raise ValueError("Invalid file name.")

    extension = safe_name.rsplit(".", 1)[1].lower()

    unique_name = (
        f"user_{user_id}_{uuid.uuid4().hex}.{extension}"
    )

    file_path = os.path.join(UPLOAD_FOLDER, unique_name)

    uploaded_file.save(file_path)

    return unique_name


# ==================================================
# HOME
# ==================================================

@app.route("/")
def home():

    with get_db_connection() as connection:

        latest_jobs = connection.execute("""
            SELECT * FROM jobs
            ORDER BY created_at DESC
            LIMIT 3
        """).fetchall()

    return render_template(
        "index.html",
        latest_jobs=latest_jobs
    )


# ==================================================
# REGISTRATION
# ==================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")

        if not name or not email or not password:
            flash("Please fill in all required fields.", "error")
            return render_template("register.html")

        if role not in ["job_seeker", "recruiter"]:
            flash("Please select a valid account type.", "error")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("register.html")

        try:

            with get_db_connection() as connection:

                connection.execute("""
                    INSERT INTO users (name, email, password, role)
                    VALUES (?, ?, ?, ?)
                """, (
                    name,
                    email,
                    generate_password_hash(password),
                    role
                ))

        except sqlite3.IntegrityError:

            flash("This email is already registered.", "error")
            return render_template("register.html")

        flash("Account created successfully! Please log in.", "success")

        return redirect(url_for("login"))

    return render_template("register.html")


# ==================================================
# LOGIN
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with get_db_connection() as connection:

            user = connection.execute("""
                SELECT * FROM users
                WHERE email = ?
            """, (email,)).fetchone()

        if user and check_password_hash(user["password"], password):

            session.clear()

            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_role"] = user["role"]

            flash("Login successful!", "success")

            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out successfully.", "success")

    return redirect(url_for("login"))


# ==================================================
# MY PROFILE - JOB SEEKER
# ==================================================

@app.route("/my-profile", methods=["GET", "POST"])
@role_required("job_seeker")
def my_profile():

    user_id = session["user_id"]

    with get_db_connection() as connection:

        user = connection.execute("""
            SELECT * FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        profile = connection.execute("""
            SELECT * FROM job_seeker_profiles
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()

        phone = request.form.get("phone", "").strip()
        location = request.form.get("location", "").strip()

        university = request.form.get("university", "").strip()
        degree = request.form.get("degree", "").strip()
        branch = request.form.get("branch", "").strip()
        graduation_year = request.form.get("graduation_year", "").strip()

        skills = request.form.get("skills", "").strip()
        certifications = request.form.get("certifications", "").strip()

        internships = request.form.get("internships", "").strip()
        previous_jobs = request.form.get("previous_jobs", "").strip()
        projects = request.form.get("projects", "").strip()
        other_details = request.form.get("other_details", "").strip()

        uploaded_file = request.files.get("resume_file")

        if not name or not email:
            flash("Name and email are required.", "error")
            return redirect(url_for("my_profile"))

        try:

            with get_db_connection() as connection:

                existing_user = connection.execute("""
                    SELECT id FROM users
                    WHERE email = ? AND id != ?
                """, (email, user_id)).fetchone()

                if existing_user:
                    flash("This email is already used by another account.", "error")
                    return redirect(url_for("my_profile"))

                current_profile = connection.execute("""
                    SELECT resume_filename
                    FROM job_seeker_profiles
                    WHERE user_id = ?
                """, (user_id,)).fetchone()

                resume_filename = (
                    current_profile["resume_filename"]
                    if current_profile else None
                )

                if uploaded_file and uploaded_file.filename:

                    resume_filename = save_uploaded_resume(
                        uploaded_file,
                        user_id
                    )

                connection.execute("""
                    UPDATE users
                    SET name = ?, email = ?
                    WHERE id = ?
                """, (name, email, user_id))

                connection.execute("""
                    INSERT INTO job_seeker_profiles (
                        user_id, phone, location,
                        university, degree, branch, graduation_year,
                        skills, certifications, internships,
                        previous_jobs, projects, other_details,
                        resume_filename, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                            CURRENT_TIMESTAMP)

                    ON CONFLICT(user_id) DO UPDATE SET
                        phone = excluded.phone,
                        location = excluded.location,
                        university = excluded.university,
                        degree = excluded.degree,
                        branch = excluded.branch,
                        graduation_year = excluded.graduation_year,
                        skills = excluded.skills,
                        certifications = excluded.certifications,
                        internships = excluded.internships,
                        previous_jobs = excluded.previous_jobs,
                        projects = excluded.projects,
                        other_details = excluded.other_details,
                        resume_filename = excluded.resume_filename,
                        updated_at = CURRENT_TIMESTAMP
                """, (
                    user_id,
                    phone,
                    location,
                    university,
                    degree,
                    branch,
                    graduation_year,
                    skills,
                    certifications,
                    internships,
                    previous_jobs,
                    projects,
                    other_details,
                    resume_filename
                ))

            session["user_name"] = name

            flash("Your profile has been saved successfully!", "success")

            return redirect(url_for("my_profile"))

        except ValueError as error:

            flash(str(error), "error")
            return redirect(url_for("my_profile"))

        except sqlite3.IntegrityError:

            flash("Could not save your profile. Please check your details.", "error")
            return redirect(url_for("my_profile"))

    return render_template(
        "my_profile.html",
        user=user,
        profile=profile
    )


# ==================================================
# DASHBOARD
# ==================================================

@app.route("/dashboard")
@login_required
def dashboard():

    with get_db_connection() as connection:

        if session["user_role"] == "job_seeker":

            applications = connection.execute("""
                SELECT applications.*, jobs.title, jobs.company
                FROM applications
                JOIN jobs ON applications.job_id = jobs.id
                WHERE applications.applicant_id = ?
                ORDER BY applications.applied_at DESC
            """, (session["user_id"],)).fetchall()

            return render_template(
                "dashboard.html",
                applications=applications,
                jobs=None
            )

        jobs = connection.execute("""
            SELECT jobs.*,
            (
                SELECT COUNT(*)
                FROM applications
                WHERE applications.job_id = jobs.id
            ) AS application_count
            FROM jobs
            WHERE recruiter_id = ?
            ORDER BY created_at DESC
        """, (session["user_id"],)).fetchall()

    return render_template(
        "dashboard.html",
        jobs=jobs,
        applications=None
    )


# ==================================================
# JOB LISTINGS
# ==================================================

@app.route("/jobs")
def jobs():

    search = request.args.get("q", "").strip()

    with get_db_connection() as connection:

        if search:

            listings = connection.execute("""
                SELECT jobs.*, users.name AS recruiter_name
                FROM jobs
                JOIN users ON jobs.recruiter_id = users.id
                WHERE jobs.title LIKE ?
                OR jobs.company LIKE ?
                OR jobs.location LIKE ?
                ORDER BY jobs.created_at DESC
            """, (
                f"%{search}%",
                f"%{search}%",
                f"%{search}%"
            )).fetchall()

        else:

            listings = connection.execute("""
                SELECT jobs.*, users.name AS recruiter_name
                FROM jobs
                JOIN users ON jobs.recruiter_id = users.id
                ORDER BY jobs.created_at DESC
            """).fetchall()

    return render_template(
        "jobs.html",
        jobs=listings,
        search=search
    )


# ==================================================
# POST JOB
# ==================================================

@app.route("/post-job", methods=["GET", "POST"])
@role_required("recruiter")
def post_job():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        company = request.form.get("company", "").strip()
        location = request.form.get("location", "").strip()
        job_type = request.form.get("job_type", "").strip()
        salary = request.form.get("salary", "").strip()
        description = request.form.get("description", "").strip()

        if not all([title, company, location, job_type, description]):

            flash("Please complete all required fields.", "error")
            return render_template("post_job.html")

        with get_db_connection() as connection:

            connection.execute("""
                INSERT INTO jobs (
                    recruiter_id, title, company,
                    location, job_type, salary, description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                session["user_id"],
                title,
                company,
                location,
                job_type,
                salary,
                description
            ))

        flash("Job posted successfully!", "success")

        return redirect(url_for("dashboard"))

    return render_template("post_job.html")


# ==================================================
# APPLY FOR JOB
# ==================================================

@app.route("/apply/<int:job_id>", methods=["GET", "POST"])
@role_required("job_seeker")
def apply(job_id):

    with get_db_connection() as connection:

        job = connection.execute("""
            SELECT * FROM jobs
            WHERE id = ?
        """, (job_id,)).fetchone()

        profile = connection.execute("""
            SELECT resume_filename
            FROM job_seeker_profiles
            WHERE user_id = ?
        """, (session["user_id"],)).fetchone()

        already_applied = connection.execute("""
            SELECT id FROM applications
            WHERE job_id = ? AND applicant_id = ?
        """, (job_id, session["user_id"])).fetchone()

    if job is None:
        abort(404)

    if already_applied:
        flash("You have already applied for this job.", "error")
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        uploaded_file = request.files.get("resume")
        cover_letter = request.form.get("cover_letter", "").strip()

        # Use a newly uploaded resume if provided.
        # Otherwise, use the resume saved in My Profile.

        if uploaded_file and uploaded_file.filename:

            try:
                resume_filename = save_uploaded_resume(
                    uploaded_file,
                    session["user_id"]
                )

            except ValueError as error:

                flash(str(error), "error")
                return render_template(
                    "apply.html",
                    job=job,
                    has_profile_resume=bool(
                        profile and profile["resume_filename"]
                    )
                )

        elif profile and profile["resume_filename"]:

            resume_filename = profile["resume_filename"]

        else:

            flash(
                "Please upload a resume in My Profile or on this application page.",
                "error"
            )

            return render_template(
                "apply.html",
                job=job,
                has_profile_resume=False
            )

        with get_db_connection() as connection:

            try:

                connection.execute("""
                    INSERT INTO applications (
                        job_id, applicant_id,
                        resume_filename, cover_letter
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    job_id,
                    session["user_id"],
                    resume_filename,
                    cover_letter
                ))

            except sqlite3.IntegrityError:

                flash("You have already applied for this job.", "error")
                return redirect(url_for("dashboard"))

        flash("Your application has been submitted!", "success")

        return redirect(url_for("dashboard"))

    return render_template(
        "apply.html",
        job=job,
        has_profile_resume=bool(
            profile and profile["resume_filename"]
        )
    )


# ==================================================
# RECRUITER APPLICATIONS
# ==================================================

@app.route("/applications/<int:job_id>")
@role_required("recruiter")
def view_applications(job_id):

    with get_db_connection() as connection:

        job = connection.execute("""
            SELECT * FROM jobs
            WHERE id = ? AND recruiter_id = ?
        """, (
            job_id,
            session["user_id"]
        )).fetchone()

        if job is None:
            abort(404)

        applications = connection.execute("""
            SELECT
                applications.*,
                users.name AS applicant_name,
                users.email AS applicant_email,
                profiles.phone AS applicant_phone,
                profiles.location AS applicant_location,
                profiles.university AS applicant_university,
                profiles.degree AS applicant_degree,
                profiles.branch AS applicant_branch,
                profiles.graduation_year AS applicant_graduation_year,
                profiles.skills AS applicant_skills,
                profiles.certifications AS applicant_certifications,
                profiles.internships AS applicant_internships,
                profiles.previous_jobs AS applicant_previous_jobs,
                profiles.projects AS applicant_projects,
                profiles.other_details AS applicant_other_details,
                profiles.resume_filename AS profile_resume_filename
            FROM applications
            JOIN users
                ON applications.applicant_id = users.id
            LEFT JOIN job_seeker_profiles AS profiles
                ON applications.applicant_id = profiles.user_id
            WHERE applications.job_id = ?
            ORDER BY applications.applied_at DESC
        """, (job_id,)).fetchall()

    return render_template(
        "applications.html",
        job=job,
        applications=applications
    )


# ==================================================
# DOWNLOAD APPLICATION RESUME
# ==================================================

@app.route("/application-resume/<int:application_id>")
@role_required("recruiter")
def download_application_resume(application_id):

    with get_db_connection() as connection:

        application = connection.execute("""
            SELECT applications.resume_filename
            FROM applications
            JOIN jobs ON applications.job_id = jobs.id
            WHERE applications.id = ?
            AND jobs.recruiter_id = ?
        """, (
            application_id,
            session["user_id"]
        )).fetchone()

    if application is None:
        abort(404)

    filename = application["resume_filename"]

    if not filename:
        abort(404)

    file_path = os.path.join(UPLOAD_FOLDER, filename)

    if not os.path.isfile(file_path):
        abort(404)

    return send_file(
        file_path,
        as_attachment=True,
        download_name=filename
    )


# ==================================================
# DOWNLOAD PROFILE RESUME
# ==================================================

@app.route("/profile-resume/<int:application_id>")
@role_required("recruiter")
def download_profile_resume(application_id):

    with get_db_connection() as connection:

        profile = connection.execute("""
            SELECT profiles.resume_filename
            FROM applications
            JOIN jobs
                ON applications.job_id = jobs.id
            JOIN job_seeker_profiles AS profiles
                ON applications.applicant_id = profiles.user_id
            WHERE applications.id = ?
            AND jobs.recruiter_id = ?
        """, (
            application_id,
            session["user_id"]
        )).fetchone()

    if profile is None or not profile["resume_filename"]:
        abort(404)

    filename = profile["resume_filename"]
    file_path = os.path.join(UPLOAD_FOLDER, filename)

    if not os.path.isfile(file_path):
        abort(404)

    return send_file(
        file_path,
        as_attachment=True,
        download_name=filename
    )


# ==================================================
# UPDATE APPLICATION STATUS
# ==================================================

@app.route(
    "/application/<int:application_id>/status",
    methods=["POST"]
)
@role_required("recruiter")
def update_application_status(application_id):

    status = request.form.get("status", "")

    allowed_statuses = [
        "Submitted",
        "Under Review",
        "Shortlisted",
        "Rejected",
        "Hired"
    ]

    if status not in allowed_statuses:
        abort(400)

    with get_db_connection() as connection:

        application = connection.execute("""
            SELECT applications.id, jobs.recruiter_id
            FROM applications
            JOIN jobs ON applications.job_id = jobs.id
            WHERE applications.id = ?
        """, (application_id,)).fetchone()

        if application is None:
            abort(404)

        if application["recruiter_id"] != session["user_id"]:
            abort(403)

        connection.execute("""
            UPDATE applications
            SET status = ?
            WHERE id = ?
        """, (status, application_id))

    flash("Application status updated.", "success")

    return redirect(request.referrer or url_for("dashboard"))


# ==================================================
# ERROR PAGES
# ==================================================

@app.errorhandler(403)
def forbidden(error):

    return render_template(
        "error.html",
        code=403,
        message="You do not have permission to view this page."
    ), 403


@app.errorhandler(404)
def not_found(error):

    return render_template(
        "error.html",
        code=404,
        message="The page you requested could not be found."
    ), 404


@app.errorhandler(413)
def file_too_large(error):

    return render_template(
        "error.html",
        code=413,
        message="Your file is too large. Maximum size is 5 MB."
    ), 413


# ==================================================
# START APPLICATION
# ==================================================

create_tables()

if __name__ == "__main__":
    app.run(debug=True)