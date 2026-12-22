import os, io
from datetime import datetime, timezone, timedelta
import hashlib
import secrets
import sqlite3, tempfile
import logging
from dotenv import load_dotenv
from functools import wraps
from flask import Flask, app, render_template, request, redirect, url_for, flash, send_file, abort, after_this_request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy, query
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import or_,func
from werkzeug.security import generate_password_hash,check_password_hash
from zoneinfo import ZoneInfo

load_dotenv()

db = SQLAlchemy()
migrate = Migrate()
lm = LoginManager()
lm.login_view = "login"
csrf = CSRFProtect()

limiter = Limiter(
    key_func=get_remote_address
)

class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(160), nullable=False)

    email = db.Column(db.String(254), unique=True, nullable=True)
    is_email_verified = db.Column(db.Boolean, default=False, nullable=False)

    role = db.Column(db.String(20), default="staff", nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    must_change_password = db.Column(
        db.Boolean,
        default=False,
        nullable=False
    )

    session_version = db.Column(
        db.Integer,
        default=1,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None)
    )

    def set_password(self, p):
        self.password_hash = generate_password_hash(p)

    def check_password(self, p):
        return check_password_hash(self.password_hash, p)

class Member(db.Model):
    __tablename__ = "members"

    id = db.Column(db.Integer, primary_key=True)
    legacy_no = db.Column(db.String(80))
    registered_business_name = db.Column(db.Text, nullable=False)
    business_sector = db.Column(db.Text)
    sub_sector = db.Column(db.Text)
    business_address = db.Column(db.Text)
    industry_type = db.Column(db.Text)
    organization_type = db.Column(db.Text)
    year_joined = db.Column(db.Text)
    registration_no = db.Column(db.Text)
    business_size = db.Column(db.Text)
    workforce_classification = db.Column(db.Text)
    official_representatives = db.Column(db.Text)
    representative_gender = db.Column(db.Text)
    position = db.Column(db.Text)
    telephone = db.Column(db.Text)
    fax = db.Column(db.Text)
    cellphone = db.Column(db.Text)
    email = db.Column(db.Text)
    alternate_representative = db.Column(db.Text)
    remarks = db.Column(db.Text)

    membership_status = db.Column(
        db.String(30),
        default="Active",
        nullable=False
    )

    # Separate archive status from actual membership status
    is_archived = db.Column(
        db.Boolean,
        default=False,
        nullable=False
    )

    source_sheet = db.Column(db.String(120))
    source_row = db.Column(db.Integer)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None)
    )

    updated_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow
    )

class EmailVerificationToken(db.Model):
    __tablename__ = "email_verification_tokens"

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False
    )

    email = db.Column(db.String(254), nullable=False)

    token_hash = db.Column(
        db.String(64),
        unique=True,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        nullable=False
    )

    expires_at = db.Column(db.DateTime, nullable=False)

    used_at = db.Column(db.DateTime, nullable=True)

def generate_email_verification_token(user):
     # Invalidate previous unused verification tokens.
     EmailVerificationToken.query.filter_by(
         user_id=user.id,
         used_at=None
     ).delete(synchronize_session=False)

     # Generate a cryptographically secure random token.
     raw_token = secrets.token_urlsafe(32)

     # Store only its SHA-256 hash.
     token_hash = hashlib.sha256(
         raw_token.encode("utf-8")
     ).hexdigest()

     now = datetime.now(timezone.utc).replace(tzinfo=None)

     verification = EmailVerificationToken(
         user_id=user.id,
         email=user.email,
         token_hash=token_hash,
         created_at=now,
         expires_at=now + timedelta(minutes=30)
     )

     db.session.add(verification)
     db.session.commit()

     return raw_token

def verify_email_token(raw_token):
     if not raw_token:
         return False

     token_hash = hashlib.sha256(
         raw_token.encode("utf-8")
     ).hexdigest()

     now = datetime.now(timezone.utc).replace(tzinfo=None)

     verification = EmailVerificationToken.query.filter_by(
         token_hash=token_hash,
         used_at=None
     ).first()

     if not verification:
         return False

     if verification.expires_at <= now:
         return False

     user = db.session.get(User, verification.user_id)

     if not user or not user.is_active:
         return False

     # Ensure the email has not changed since token creation.
     if user.email != verification.email:
         return False

     result = EmailVerificationToken.query.filter(
         EmailVerificationToken.id == verification.id,
         EmailVerificationToken.used_at.is_(None),
         EmailVerificationToken.expires_at > now
     ).update(
         {"used_at": now},
         synchronize_session=False
     )

     if result != 1:
         return False

     user.is_email_verified = True

     db.session.commit()

     return True

def generate_password_reset_token(user):
    # Invalidate previous unused reset tokens for this user.
    PasswordResetToken.query.filter_by(
        user_id=user.id,
        used_at=None
    ).delete(synchronize_session=False)

    raw_token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    reset_token = PasswordResetToken(
        user_id=user.id,
        token_hash=token_hash,
        created_at=now,
        expires_at=now + timedelta(minutes=30)
    )

    db.session.add(reset_token)
    db.session.commit()

    return raw_token

def verify_password_reset_token(raw_token):
    if not raw_token:
        return None

    token_hash = hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    reset_token = PasswordResetToken.query.filter_by(
        token_hash=token_hash,
        used_at=None
    ).first()

    if not reset_token:
        return None

    if reset_token.expires_at <= now:
        return None

    user = db.session.get(User, reset_token.user_id)

    if not user or not user.is_active:
        return None

    if not user.email or not user.is_email_verified:
        return None

    return reset_token

def send_email(recipient, subject, body):
    import json
    import urllib.request
    import urllib.error
    from urllib.parse import urlparse

    email_api_url = os.getenv("EMAIL_API_URL", "").strip()
    email_api_secret = os.getenv("EMAIL_API_SECRET", "")

    if not email_api_url or not email_api_secret:
        app.logger.error("Email API configuration is missing.")
        return False

    payload = {
        "secret": email_api_secret,
        "to": recipient,
        "subject": subject,
        "body": body
    }

    data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        email_api_url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(NoRedirectHandler())

    try:
        try:
            with opener.open(request, timeout=20) as response:
                response_body = response.read().decode("utf-8")

        except urllib.error.HTTPError as error:
            if error.code != 302:
                app.logger.error(
                    "Email API returned HTTP %s.",
                    error.code
                )
                return False

            location = error.headers.get("Location")

            if not location:
                app.logger.error(
                    "Email API redirect did not contain a location."
                )
                return False

            parsed = urlparse(location)

            if (
                parsed.scheme != "https"
                or parsed.hostname != "script.googleusercontent.com"
                or not parsed.path.startswith("/macros/echo")
            ):
                app.logger.error(
                    "Email API returned an unexpected redirect."
                )
                return False

            with urllib.request.urlopen(location, timeout=20) as response:
                response_body = response.read().decode("utf-8")

        result = json.loads(response_body)

        if result.get("success") is True:
            return True

        app.logger.error(
            "Email API reported unsuccessful delivery."
        )
        return False

    except Exception:
        app.logger.exception("Email delivery failed.")
        return False

def send_password_change_notification(user):
    if not user.email or not user.is_email_verified:
        return False

    body = (
        f"Hello {user.full_name},\n\n"
        "This is a security notification that the password "
        "for your GSCCCII Membership System account was changed.\n\n"
        "If you made this change, no further action is needed.\n\n"
        "If you did not authorize this change, please contact "
        "the GSCCCII Secretariat immediately.\n\n"
        "For your security, this email does not contain your password."
    )

    sent = send_email(
        user.email,
        "Password Changed - GSCCCII Membership System",
        body
    )

    if not sent:
        app.logger.error(
            "Password change notification could not be sent for user ID %s.",
            user.id
        )

    return sent

class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False
    )

    token_hash = db.Column(
        db.String(64),
        unique=True,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        nullable=False
    )

    expires_at = db.Column(db.DateTime, nullable=False)

    used_at = db.Column(db.DateTime, nullable=True)

def invalidate_password_reset_tokens(user_id):
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    PasswordResetToken.query.filter_by(
        user_id=user_id,
        used_at=None
    ).update(
        {"used_at": now},
        synchronize_session=False
    )

class AuditLog(db.Model):
 __tablename__="audit_logs"
 id=db.Column(db.Integer,primary_key=True); user_id=db.Column(db.Integer,db.ForeignKey("users.id",ondelete="SET NULL")); action=db.Column(db.String(80),nullable=False); record_type=db.Column(db.String(80)); record_id=db.Column(db.Integer); details=db.Column(db.Text); created_at=db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

@lm.user_loader
def load_user(uid):
    user = db.session.get(User, int(uid))

    if not user or not user.is_active:
        return None

    if session.get("session_version") != user.session_version:
        return None

    return user

def staff_or_admin(fn):
 @wraps(fn)
 @login_required
 def w(*a,**k):
  if current_user.role not in ("admin","staff"): abort(403)
  return fn(*a,**k)
 return w

def admin(fn):
 @wraps(fn)
 @login_required
 def w(*a,**k):
  if current_user.role!="admin": abort(403)
  return fn(*a,**k)
 return w

def validate_password(password):
    if len(password) < 15:
        return "Password must contain at least 15 characters."

    if len(password) > 128:
        return "Password must not exceed 128 characters."

    return None

def log(action,typ=None,rid=None,details=None): db.session.add(AuditLog(user_id=current_user.id if current_user.is_authenticated else None,action=action,record_type=typ,record_id=rid,details=details))
def create_app():
 app = Flask(__name__, instance_relative_config=True)
 app.logger.setLevel(logging.INFO)
 os.makedirs(app.instance_path, exist_ok=True)

 # Environment-specific security configuration
 app_env = os.getenv("APP_ENV", "development")

 if app_env not in ("development", "production"):
     raise RuntimeError(
         "APP_ENV must be either 'development' or 'production'."
     )

 secret_key = os.getenv("SECRET_KEY")
 ratelimit_storage_uri = os.getenv("RATELIMIT_STORAGE_URI")

 database_url = os.getenv("DATABASE_URL")

 if app_env == "production":
     if not database_url:
         raise RuntimeError(
             "DATABASE_URL must be configured in production."
         )

     if not database_url.startswith(
         ("postgresql://", "postgresql+psycopg://")
     ):
         raise RuntimeError(
             "Production database must use PostgreSQL."
         )

     if database_url.startswith("postgresql://"):
         database_url = database_url.replace(
             "postgresql://",
             "postgresql+psycopg://",
             1
         )

 else:
     database_url = database_url or (
         "sqlite:///" + os.path.join(
             app.instance_path, "gscccii.db"
         )
     )

 if app_env == "production":
     if not secret_key:
         raise RuntimeError(
             "SECRET_KEY must be configured in production."
         )

     if not ratelimit_storage_uri:
         raise RuntimeError(
             "RATELIMIT_STORAGE_URI must be configured in production."
         )

     if not ratelimit_storage_uri.startswith(("redis://", "rediss://")):
         raise RuntimeError(
             "Production rate-limit storage must use Redis."
         )
 else:
     secret_key = secret_key or "development-only-change-me"
     ratelimit_storage_uri = ratelimit_storage_uri or "memory://"

 app.config.update(
  SECRET_KEY=secret_key,
  DEBUG=False,
  PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
  SQLALCHEMY_DATABASE_URI=database_url,
  
  SQLALCHEMY_ENGINE_OPTIONS={
      "pool_pre_ping": True
  },
  
  SQLALCHEMY_TRACK_MODIFICATIONS=False,
  MAX_CONTENT_LENGTH=16 * 1024 * 1024,
  
  TRUSTED_HOSTS=(
      ["gscccii-membership-system.onrender.com"]
      if app_env == "production"
      else None
  ),

  RATELIMIT_STORAGE_URI=ratelimit_storage_uri,

  SESSION_COOKIE_HTTPONLY=True,
  SESSION_COOKIE_SAMESITE="Lax",
  SESSION_COOKIE_SECURE=(app_env == "production"),

  REMEMBER_COOKIE_HTTPONLY=True,
  REMEMBER_COOKIE_SECURE=(app_env == "production"),
  REMEMBER_COOKIE_SAMESITE="Lax"
 )

 db.init_app(app)
 migrate.init_app(app, db)
 lm.init_app(app)
 csrf.init_app(app)
 limiter.init_app(app)

 @app.template_filter("manila_time")
 def manila_time(value):
    if value is None:
        return ""

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(
        ZoneInfo("Asia/Manila")
    ).strftime("%Y-%m-%d %I:%M:%S %p")

 @app.context_processor
 def globals(): return {"app_name":"GSCCCII Membership Management System"}

 @app.route("/")
 def root(): return redirect(url_for("dashboard") if current_user.is_authenticated else url_for("login"))

 @app.before_request
 def enforce_password_change():
     if (
         current_user.is_authenticated
         and current_user.must_change_password
         and request.endpoint not in (
             "change_password",
             "logout",
             "static",
         )
     ):
         flash(
             "You must change your temporary password before accessing the platform.",
             "warning"
         )
         return redirect(url_for("change_password"))

 @app.route("/login", methods=["GET", "POST"])
 @limiter.limit("5 per minute", methods=["POST"])
 def login():
    if request.method == "POST":
        u = User.query.filter_by(
            username=request.form.get("username", "").strip()
        ).first()

        if (
            u
            and u.is_active
            and u.check_password(request.form.get("password", ""))
        ):
            session.clear()
            session.permanent = True
            login_user(u)
            session["session_version"] = u.session_version

            log("Login")
            db.session.commit()

            if u.must_change_password:
                flash(
                    "Your administrator has reset your password. Please change your temporary password before continuing.",
                    "warning"
                )
                return redirect(url_for("change_password"))

            return redirect(url_for("dashboard"))

        log(
            "Failed Login",
            typ="User",
            details=f"Failed login attempt for username: {request.form.get('username', '').strip()}"
        )
        db.session.commit()

        flash("Invalid username or password.", "danger")

    return render_template("login.html")

 @app.route("/logout", methods=["POST"])
 @login_required
 def logout():
     log("Logout")
     db.session.commit()

     logout_user()
     session.clear()

     flash("You have been signed out.", "success")
     return redirect(url_for("login"))

 @app.route("/verify-email/<token>", methods=["GET", "POST"])
 def verify_email(token):
     if request.method == "POST":
         if verify_email_token(token):
             flash(
                 "Your email address has been successfully verified.",
                 "success"
             )
         else:
             flash(
                 "This verification link is invalid, expired, or already used.",
                 "danger"
             )
         if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

         return redirect(url_for("login"))

     return render_template("verify_email.html", token=token)

 @app.route("/resend-verification", methods=["POST"])
 @login_required
 @limiter.limit("3 per hour")
 def resend_verification():
     if not current_user.email:
         flash(
             "Please add an email address to your account first.",
             "danger"
         )
         return redirect(url_for("dashboard"))

     if current_user.is_email_verified:
         flash(
             "Your email address is already verified.",
             "info"
         )
         return redirect(url_for("dashboard"))

     token = generate_email_verification_token(current_user)

     verification_url = url_for(
         "verify_email",
         token=token,
         _external=True
     )

     body = (
         f"Hello {current_user.full_name},\n\n"
         "Please verify your email address for the "
         "GSCCCII Membership System by opening this link:\n\n"
         f"{verification_url}\n\n"
         "This link expires in 30 minutes and can only be used once.\n\n"
         "If you did not request this email, you can ignore it."
     )

     sent = send_email(
         current_user.email,
         "Verify Your Email - GSCCCII Membership System",
         body
     )

     if sent:
         flash(
             "A verification email has been sent to your registered address.",
             "success"
         )
     else:
         flash(
             "We could not send the verification email. Please try again later.",
             "danger"
         )

     return redirect(url_for("dashboard"))

 @app.route("/forgot-password", methods=["GET", "POST"])
 @limiter.limit("5 per hour", methods=["POST"])
 def forgot_password():
     if request.method == "POST":
         email = request.form.get("email", "").strip().lower()

         user = User.query.filter(
             db.func.lower(User.email) == email,
             User.is_active.is_(True),
             User.is_email_verified.is_(True)
         ).first()

         if user:
             token = generate_password_reset_token(user)

             reset_url = url_for(
                 "reset_password",
                 token=token,
                 _external=True
             )

             body = (
                 f"Hello {user.full_name},\n\n"
                 "We received a request to reset your password "
                 "for the GSCCCII Membership System.\n\n"
                 "Open the link below to choose a new password:\n\n"
                 f"{reset_url}\n\n"
                 "This link expires in 30 minutes and can only be used once.\n\n"
                 "If you did not request a password reset, "
                 "you can ignore this email."
             )

             sent = send_email(
                 user.email,
                 "Password Reset - GSCCCII Membership System",
                 body
             )

             if not sent:
                 app.logger.error(
                     "Password reset email could not be sent."
                 )

         flash(
             "If an active account has a verified email address "
             "matching the one entered, a password reset link "
             "will be sent.",
             "info"
         )

         return redirect(url_for("login"))

     return render_template("forgot_password.html")

 @app.route("/reset-password/<token>", methods=["GET", "POST"])
 @limiter.limit("10 per hour", methods=["POST"])
 def reset_password(token):
     reset_token = verify_password_reset_token(token)

     if not reset_token:
         flash(
             "This password reset link is invalid, expired, "
             "or already used.",
             "danger"
         )
         return redirect(url_for("forgot_password"))

     user = db.session.get(User, reset_token.user_id)

     if not user or not user.is_active:
         flash(
             "This password reset link is no longer valid.",
             "danger"
         )
         return redirect(url_for("forgot_password"))

     if request.method == "POST":
         password = request.form.get("password", "")
         confirm_password = request.form.get("confirm_password", "")

         password_error = validate_password(password)

         if password_error:
             flash(password_error, "danger")

         elif password != confirm_password:
             flash(
                 "The passwords do not match.",
                 "danger"
             )

         elif user.check_password(password):
             flash(
                 "Your new password must be different from your current password.",
                 "danger"
             )

         else:
             now = datetime.now(timezone.utc).replace(tzinfo=None)

             consumed = PasswordResetToken.query.filter(
                 PasswordResetToken.id == reset_token.id,
                 PasswordResetToken.used_at.is_(None),
                 PasswordResetToken.expires_at > now
             ).update(
                 {"used_at": now},
                 synchronize_session=False
             )

             if consumed != 1:
                 db.session.rollback()
                 flash(
                     "This password reset link is invalid, expired, or already used.",
                     "danger"
                 )
                 return redirect(url_for("forgot_password"))

             user.set_password(password)
             user.session_version += 1

             # Invalidate all other outstanding reset tokens.
             invalidate_password_reset_tokens(user.id)

             log(
                 "Reset password",
                 "User",
                 user.id,
                 f"Password reset completed for username: {user.username}"
             )

             db.session.commit()

             send_password_change_notification(user)

             flash(
                 "Your password has been reset successfully. "
                 "You can now sign in using your new password.",
                 "success"
             )

             return redirect(url_for("login"))

     return render_template("email_reset_password.html")

 @app.route("/change-password", methods=["GET", "POST"])
 @login_required
 @limiter.limit("5 per minute", methods=["POST"])
 def change_password():
     if request.method == "POST":
         current_password = request.form.get("current_password", "")
         new_password = request.form.get("new_password", "")
         confirm_password = request.form.get("confirm_password", "")

         if not current_user.check_password(current_password):
             flash("Your current password is incorrect.", "danger")
             return redirect(url_for("change_password"))

         password_error = validate_password(new_password)

         if password_error:
             flash(password_error, "danger")
             return redirect(url_for("change_password"))

         if new_password != confirm_password:
             flash("The new passwords do not match.", "danger")
             return redirect(url_for("change_password"))

         if current_user.check_password(new_password):
             flash("Your new password must be different from your current password.", "danger")
             return redirect(url_for("change_password"))

         # Determine whether this is a forced password change.
         is_forced_change = current_user.must_change_password

         current_user.set_password(new_password)
         current_user.must_change_password = False
         current_user.session_version += 1

         invalidate_password_reset_tokens(current_user.id)

         log("Change Password")
         db.session.commit()

         send_password_change_notification(current_user)

         if is_forced_change:
             # Keep the current session active.
             session["session_version"] = current_user.session_version

             flash(
                 "Your password has been updated successfully. Welcome to the GSCCCII Membership System!",
                 "success"
             )
             return redirect(url_for("dashboard"))

         # Regular password change: require sign-in again.
         logout_user()
         session.clear()

         flash("Your password has been changed successfully. Please sign in again.", "success")
         return redirect(url_for("login"))

     return render_template("change_password.html")

 @app.route("/dashboard")
 @login_required
 def dashboard():
     total = Member.query.count()

     active = Member.query.filter_by(
         membership_status="Active",
         is_archived=False
     ).count()

     archived = Member.query.filter_by(
         is_archived=True
     ).count()

     inactive = total - active - archived

     sectors = (
         db.session.query(
             Member.business_sector,
             func.count(Member.id)
         )
         .filter_by(is_archived=False)
         .group_by(Member.business_sector)
         .order_by(
             func.count(Member.id).desc(),
             Member.business_sector.asc()
         )
         .all()
     )

     statuses = (
         db.session.query(
             Member.membership_status,
             func.count(Member.id)
         )
         .filter_by(is_archived=False)
         .group_by(Member.membership_status)
         .order_by(
             func.count(Member.id).desc(),
             Member.membership_status.asc()
         )
         .all()
     )

     recent = (
         Member.query
         .filter_by(is_archived=False)
         .order_by(Member.updated_at.desc())
         .limit(8)
         .all()
     )

     return render_template(
         "dashboard.html",
         total=total,
         active=active,
         archived=archived,
         inactive=inactive,
         sectors=sectors,
         statuses=statuses,
         recent=recent
     )

 @app.route("/members")
 @login_required
 def members():
     q = request.args.get("q", "").strip()
     sector = request.args.get("sector", "")
     status = request.args.get("status", "")
     business_size = request.args.get("business_size", "")

     page = request.args.get("page", 1, type=int)
     per_page = get_per_page("members")

     # Exclude archived records from the regular directory
     query = Member.query.filter_by(is_archived=False)

     # Search business name, registration number,
     # representative, and email
     if q:
         like = "%" + q + "%"
         query = query.filter(
             or_(
                 Member.registered_business_name.ilike(like),
                 Member.registration_no.ilike(like),
                 Member.official_representatives.ilike(like),
                 Member.email.ilike(like)
             )
         )

     # Filter by business sector
     if sector:
         query = query.filter_by(business_sector=sector)

     # Filter by membership status
     if status:
         query = query.filter_by(membership_status=status)

     # Filter by business size
     if business_size:
         query = query.filter_by(business_size=business_size)

     # Retrieve matching members with pagination
     pagination = query.order_by(
         Member.registered_business_name
     ).paginate(
         page=page,
         per_page=per_page,
         error_out=False
     )

     # Retrieve available business sectors
     sectors = [
         x[0] for x in
         db.session.query(Member.business_sector)
         .filter(Member.business_sector.isnot(None))
         .distinct()
         .order_by(Member.business_sector)
         .all()
     ]

     # Retrieve available business sizes
     business_sizes = [
         x[0] for x in
         db.session.query(Member.business_size)
         .filter(Member.business_size.isnot(None))
         .distinct()
         .order_by(Member.business_size)
         .all()
     ]

     return render_template(
         "members.html",
         members=pagination.items,
         pagination=pagination,
         per_page=per_page,
         q=q,
         sector=sector,
         status=status,
         business_size=business_size,
         sectors=sectors,
         business_sizes=business_sizes
     )

 @app.route("/members/new",methods=["GET","POST"])
 @staff_or_admin
 def new_member():
  if request.method=="POST":
   m=Member(); save_form(m); db.session.add(m); db.session.flush(); log("Create member","Member",m.id,m.registered_business_name); db.session.commit(); flash("Member record created.","success"); return redirect(url_for("detail",mid=m.id))
  return render_template("member_form.html",member=None)
 @app.route("/members/<int:mid>")
 @login_required
 def detail(mid): return render_template("member_detail.html",member=db.get_or_404(Member,mid))
 @app.route("/members/<int:mid>/edit",methods=["GET","POST"])
 @staff_or_admin
 def edit(mid):
  m=db.get_or_404(Member,mid)
  if request.method=="POST": save_form(m); log("Update member","Member",m.id,m.registered_business_name); db.session.commit(); flash("Member record updated.","success"); return redirect(url_for("detail",mid=m.id))
  return render_template("member_form.html",member=m)

 @app.post("/members/<int:mid>/archive")
 @admin
 def archive(mid):
     m = db.get_or_404(Member, mid)

     if m.is_archived:
         flash("This member is already archived.", "info")
         return redirect(url_for("detail", mid=m.id))

     m.is_archived = True

     log(
         "Archive member",
         "Member",
         m.id,
         m.registered_business_name
     )

     db.session.commit()

     flash("Member successfully archived.", "success")
     return redirect(url_for("detail", mid=m.id))

 @app.route("/members/archived")
 @admin
 def archived_members():
     q = request.args.get("q", "").strip()

     page = request.args.get("page", 1, type=int)
     per_page = get_per_page("archived_members")

     # Retrieve only archived records
     query = Member.query.filter_by(is_archived=True)

     if q:
         like = "%" + q + "%"
         query = query.filter(
             or_(
                 Member.registered_business_name.ilike(like),
                 Member.registration_no.ilike(like)
             )
         )

     pagination = query.order_by(
         Member.registered_business_name
     ).paginate(
         page=page,
         per_page=per_page,
         error_out=False
     )

     return render_template(
         "archived_members.html",
         members=pagination.items,
         pagination=pagination,
         per_page=per_page,
         q=q
     )

 @app.post("/members/<int:mid>/restore")
 @admin
 def restore_member(mid):
     m = db.get_or_404(Member, mid)

     if not m.is_archived:
         flash("This member is not archived.", "info")
         return redirect(url_for("detail", mid=m.id))

     m.is_archived = False

     log(
         "Restore member",
         "Member",
         m.id,
         m.registered_business_name
     )

     db.session.commit()

     flash("Member successfully restored.", "success")
     return redirect(url_for("archived_members"))

 @app.route("/users", methods=["GET", "POST"])
 @admin
 def users():
     if request.method == "POST":
         username = request.form.get("username", "").strip()
         password = request.form.get("password", "")
         name = request.form.get("full_name", "").strip()
         email = request.form.get("email", "").strip().lower()
         role = request.form.get("role", "staff")

         password_error = validate_password(password)

         if (
             not username
             or len(username) > 80
             or not name
             or len(name) > 160
             or password_error
             or role not in ("admin", "staff", "viewer")
         ):
             flash(
                 password_error or "Please provide valid account details.",
                 "danger"
             )

         elif email and (
             len(email) > 254
             or email.count("@") != 1
             or " " in email
             or "." not in email.split("@")[-1]
         ):
             flash("Please provide a valid email address.", "danger")

         elif User.query.filter_by(username=username).first():
             flash("Username already exists.", "danger")

         elif email and User.query.filter_by(email=email).first():
             flash("Email address is already in use.", "danger")

         else:
             u = User(
                 username=username,
                 full_name=name,
                 email=email or None,
                 role=role
             )
             u.set_password(password)

             db.session.add(u)
             db.session.flush()

             log("Create user", "User", u.id, username)

             db.session.commit()

             if u.email:
                 token = generate_email_verification_token(u)

                 verification_url = url_for(
                     "verify_email",
                     token=token,
                     _external=True
                 )

                 body = (
                     f"Hello {u.full_name},\n\n"
                     "Your account for the GSCCCII Membership "
                     "System has been created.\n\n"
                     "Please verify your email address by opening "
                     "this link:\n\n"
                     f"{verification_url}\n\n"
                     "This link expires in 30 minutes and can only "
                     "be used once.\n\n"
                     "If you did not expect this account, please "
                     "contact the GSCCCII Secretariat."
                 )

                 sent = send_email(
                     u.email,
                     "Verify Your Email - GSCCCII Membership System",
                     body
                 )

                 if sent:
                     flash(
                         "Account created. Verification email sent.",
                         "success"
                     )
                 else:
                     flash(
                         "Account created, but the verification email "
                         "could not be sent. The user can resend it "
                         "after logging in.",
                         "warning"
                     )
             else:
                 flash(
                     "Account created without an email address.",
                     "success"
                 )

             return redirect(url_for("users"))

     page = request.args.get("page", 1, type=int)
     per_page = get_per_page("users")

     pagination = User.query.order_by(
         User.username
     ).paginate(
         page=page,
         per_page=per_page,
         error_out=False
     )

     return render_template(
         "users.html",
         users=pagination.items,
         pagination=pagination,
         per_page=per_page
     )

 @app.post("/users/<int:uid>/update")
 @admin
 def update_user(uid):
     u = db.get_or_404(User, uid)

     role = request.form.get("role", u.role)
     active = request.form.get("is_active") == "1"
     email = request.form.get("email", "").strip().lower()

     if role not in ("admin", "staff", "viewer"):
         flash("Invalid role selected.", "danger")

     elif email and (
         len(email) > 254
         or email.count("@") != 1
         or " " in email
         or "." not in email.split("@")[-1]
     ):
         flash("Please provide a valid email address.", "danger")

     elif email and User.query.filter(
         User.email == email,
         User.id != u.id
     ).first():
         flash("Email address is already in use.", "danger")

     elif u.id == current_user.id and (not active or role != "admin"):
         flash(
             "You cannot deactivate or demote your own administrator account.",
             "danger"
         )

     elif (
         u.role == "admin"
         and (not active or role != "admin")
         and User.query.filter_by(role="admin", is_active=True).count() <= 1
     ):
         flash("At least one active administrator must remain.", "danger")

     else:
         old = f"role={u.role}, active={u.is_active}, email={u.email}"

         if email != u.email:
             u.email = email or None
             u.is_email_verified = False

             now = datetime.now(timezone.utc).replace(tzinfo=None)

             # Invalidate outstanding email verification tokens.
             EmailVerificationToken.query.filter(
                 EmailVerificationToken.user_id == u.id,
                 EmailVerificationToken.used_at.is_(None)
             ).update(
                 {"used_at": now},
                 synchronize_session=False
             )

             # Invalidate outstanding password reset tokens.
             invalidate_password_reset_tokens(u.id)

         if u.role != role or u.is_active != active:
             u.session_version += 1

         u.role = role
         u.is_active = active

         log(
             "Update user",
             "User",
             u.id,
             f"{u.username}: {old} -> role={role}, active={active}, email={u.email}"
         )

         db.session.commit()
         flash("User account updated.", "success")

     return redirect(url_for("users"))

 @app.post("/users/<int:uid>/delete")
 @admin
 def delete_user(uid):
     u = db.get_or_404(User, uid)

     if u.id == current_user.id:
         flash("You cannot delete your own administrator account.", "danger")

     elif (
         u.role == "admin"
         and u.is_active
         and User.query.filter_by(
             role="admin",
             is_active=True
         ).count() <= 1
     ):
         flash("You cannot delete the last active administrator account.", "danger")

     else:
         username = u.username
         full_name = u.full_name

         log(
             "Delete user",
             "User",
             u.id,
             f"Deleted account: {username} ({full_name})"
         )

         db.session.delete(u)
         db.session.commit()

         flash(
             f"User account '{username}' was permanently deleted.",
             "success"
         )

     return redirect(url_for("users"))

 @app.route("/users/<int:uid>/reset-password", methods=["GET", "POST"])
 @admin
 @limiter.limit("5 per hour", methods=["POST"])
 def admin_reset_password(uid):
     u = db.get_or_404(User, uid)

     if u.id == current_user.id:
         flash(
             "Use the Change Password page to update your own password.",
             "danger"
         )
         return redirect(url_for("users"))

     if request.method == "POST":
         password = request.form.get("password", "")
         confirm_password = request.form.get("confirm_password", "")

         password_error = validate_password(password)

         if password_error:
             flash(password_error, "danger")

         elif password != confirm_password:
             flash("The passwords do not match.", "danger")

         elif u.check_password(password):
             flash(
                 "The new password must be different from the user's current password.",
                 "danger"
             )

         else:
             u.set_password(password)
             u.must_change_password = True
             u.session_version += 1

             invalidate_password_reset_tokens(u.id)

             log(
                 "Reset user password",
                 "User",
                 u.id,
                 f"Password reset for username: {u.username}"
             )

             db.session.commit()

             send_password_change_notification(u)

             flash(
                 f"Password reset successfully for {u.username}.",
                 "success"
             )

             return redirect(url_for("users"))

     return render_template("admin_reset_password.html", user=u)

 @app.route("/database")
 @admin
 def database():
  total = Member.query.count()
  archived = Member.query.filter_by(is_archived=True).count()
  duplicates=db.session.query(Member.registration_no,func.count(Member.id).label("n")).filter(Member.registration_no.isnot(None),Member.registration_no!="").group_by(Member.registration_no).having(func.count(Member.id)>1).order_by(func.count(Member.id).desc()).all()
  recent_backup_note="SQLite backup is available below." if db.engine.dialect.name=="sqlite" else "This deployment uses PostgreSQL. Use pg_dump for backups; SQLite download is disabled."
  return render_template("database.html",total=total,archived=archived,duplicates=duplicates,backup_note=recent_backup_note,dialect=db.engine.dialect.name)

 @app.route("/database/backup")
 @admin
 def database_backup():
  if db.engine.dialect.name!="sqlite": abort(400)
  db.session.commit(); source=db.engine.raw_connection(); tmp=tempfile.NamedTemporaryFile(suffix=".db",delete=False); tmp.close()
  try:
   dest=sqlite3.connect(tmp.name); source.driver_connection.backup(dest); dest.close()
   log("Database backup"); db.session.commit()
   @after_this_request
   def remove_temp_file(response):
    try: os.remove(tmp.name)
    except OSError: pass
    return response
   return send_file(tmp.name,as_attachment=True,download_name=f"gscccii_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db",mimetype="application/octet-stream")
  finally:
   source.close()

 @app.route("/audit")
 @admin
 def audit():
     page = request.args.get("page", 1, type=int)
     per_page = get_per_page("audit")

     pagination = AuditLog.query.order_by(
         AuditLog.created_at.desc()
     ).paginate(
         page=page,
         per_page=per_page,
         error_out=False
     )

     return render_template(
         "audit.html",
         logs=pagination.items,
         pagination=pagination,
         per_page=per_page
     )

 @app.route("/export.xlsx")
 @staff_or_admin
 def export():
     from openpyxl import Workbook

     out = io.BytesIO()
     book = Workbook()
     sh = book.active
     sh.title = "Membership Records"

     cols = [
         ("Legacy No.", "legacy_no"),
         ("Registered Business Name", "registered_business_name"),
         ("Business Sector", "business_sector"),
         ("Sub-sector", "sub_sector"),
         ("Business Address", "business_address"),
         ("Industry Type/Nature of Business", "industry_type"),
         ("Type of Organization", "organization_type"),
         ("Year Joined", "year_joined"),
         ("GSCCCII Reg. No.", "registration_no"),
         ("Business Size", "business_size"),
         ("Workforce Classification", "workforce_classification"),
         ("Official Representative/s", "official_representatives"),
         ("Representative Gender (source heading blank)", "representative_gender"),
         ("Position", "position"),
         ("Tel. No.", "telephone"),
         ("Fax No.", "fax"),
         ("Cellphone No.", "cellphone"),
         ("Email Address", "email"),
         ("Alternate Representative", "alternate_representative"),
         ("Remarks", "remarks"),
         ("Membership Status", "membership_status")
     ]

     sh.append([x[0] for x in cols])

     # Export only unarchived membership records
     members = (
         Member.query
         .filter_by(is_archived=False)
         .order_by(Member.registered_business_name)
         .all()
     )

     for m in members:
         row = []

         for _, field in cols:
             value = getattr(m, field)

             if isinstance(value, str):
                 value = value.replace("\x00", "")

             row.append(value)

         sh.append(row)

         for cell in sh[sh.max_row]:
             if isinstance(cell.value, str):
                 cell.data_type = "s"

     sh.freeze_panes = "A2"
     sh.auto_filter.ref = sh.dimensions

     book.save(out)
     out.seek(0)

     log("Export members")
     db.session.commit()

     return send_file(
         out,
         as_attachment=True,
         download_name="GSCCCII_Membership_Export.xlsx"
     )

 def get_default_per_page():
     user_agent = request.headers.get("User-Agent", "").lower()

     mobile_keywords = ("mobile", "iphone", "ipod")

     if any(keyword in user_agent for keyword in mobile_keywords):
         return 10

     return 20

 def get_per_page(preference_key):
    allowed_sizes = [10, 20, 50, 100]
    session_key = f"per_page_{preference_key}"

    if "per_page" in request.args:
        per_page = request.args.get("per_page", type=int)

        if per_page in allowed_sizes:
            session[session_key] = per_page
            return per_page

    saved_per_page = session.get(session_key)

    if saved_per_page in allowed_sizes:
        return saved_per_page

    return get_default_per_page()

 @app.errorhandler(403)
 def forbidden(e):
     return render_template(
         "error.html",
         code=403,
         message="You do not have permission."
     ), 403

 @app.errorhandler(404)
 def page_not_found(e):
     return render_template(
         "error.html",
         code=404,
         message="The page or record you requested could not be found."
     ), 404

 @app.errorhandler(500)
 def internal_server_error(e):
     app.logger.error(
         "An internal server error occurred.",
         exc_info=(type(e), e, e.__traceback__)
     )

     db.session.rollback()

     return render_template(
         "error.html",
         code=500,
         message="An unexpected error occurred. Please try again later."
     ), 500

 return app

def save_form(m):
    business_name = request.form.get(
        "registered_business_name", ""
    ).strip()

    if not business_name:
        abort(400)

    fields = [
        "registered_business_name",
        "business_sector",
        "sub_sector",
        "business_address",
        "industry_type",
        "organization_type",
        "year_joined",
        "registration_no",
        "business_size",
        "workforce_classification",
        "official_representatives",
        "representative_gender",
        "position",
        "telephone",
        "fax",
        "cellphone",
        "email",
        "alternate_representative",
        "remarks"
    ]

    email = request.form.get("email", "").strip()

    if email and (
         len(email) > 254
         or email.count("@") != 1
         or " " in email
         or "." not in email.split("@")[-1]
     ):
        abort(400)

    for f in fields:
        value = request.form.get(f, "").strip()

        max_length = (
            2000
            if f in ("business_address", "remarks")
            else 500
        )

        if len(value) > max_length:
            abort(400)

        setattr(m, f, value or None)

    allowed_statuses = {
        "Active",
        "On Leave",
        "Withdrawn",
        "Non-Renewal"
    }

    status = request.form.get(
        "membership_status",
        "Active"
    ).strip()

    if status not in allowed_statuses:
        abort(400)

    m.membership_status = status

app = create_app()

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self'; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "base-uri 'self'; "
        "frame-ancestors 'self'; "
        "object-src 'none'"
    )

    return response

@app.cli.command("create-admin")
def create_admin():
 import getpass
 username=input("Username: ").strip(); name=input("Full name: ").strip();

 password = getpass.getpass("Password (15-128 chars): ")
 password_error = validate_password(password)

 if password_error:
    raise SystemExit(password_error)

 with app.app_context():
  if User.query.filter_by(username=username).first(): raise SystemExit("Username exists")
  u=User(username=username,full_name=name,role="admin"); u.set_password(password); db.session.add(u); db.session.commit(); print("Administrator created.")
if __name__=="__main__": app.run()
