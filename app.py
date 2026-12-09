import os, io
from datetime import datetime, timezone
import sqlite3, tempfile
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

class User(UserMixin,db.Model):
 __tablename__="users"
 id=db.Column(db.Integer,primary_key=True); username=db.Column(db.String(80),unique=True,nullable=False); password_hash=db.Column(db.String(255),nullable=False); full_name=db.Column(db.String(160),nullable=False); role=db.Column(db.String(20),default="staff",nullable=False); is_active=db.Column(db.Boolean,default=True,nullable=False); created_at=db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
 def set_password(self,p): self.password_hash=generate_password_hash(p)
 def check_password(self,p): return check_password_hash(self.password_hash,p)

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

class AuditLog(db.Model):
 __tablename__="audit_logs"
 id=db.Column(db.Integer,primary_key=True); user_id=db.Column(db.Integer,db.ForeignKey("users.id",ondelete="SET NULL")); action=db.Column(db.String(80),nullable=False); record_type=db.Column(db.String(80)); record_id=db.Column(db.Integer); details=db.Column(db.Text); created_at=db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
@lm.user_loader
def load_user(uid): return db.session.get(User,int(uid))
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
def log(action,typ=None,rid=None,details=None): db.session.add(AuditLog(user_id=current_user.id if current_user.is_authenticated else None,action=action,record_type=typ,record_id=rid,details=details))
def create_app():
 app = Flask(__name__, instance_relative_config=True)
 os.makedirs(app.instance_path, exist_ok=True)

 # Environment-specific security configuration
 app_env = os.getenv("APP_ENV", "development")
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
  SQLALCHEMY_DATABASE_URI=database_url,
  SQLALCHEMY_TRACK_MODIFICATIONS=False,
  MAX_CONTENT_LENGTH=16 * 1024 * 1024,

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
            login_user(u)
            log("Login")
            db.session.commit()
            return redirect(url_for("dashboard"))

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
         .order_by(func.count(Member.id).desc())
         .all()
     )

     statuses = (
         db.session.query(
             Member.membership_status,
             func.count(Member.id)
         )
         .filter_by(is_archived=False)
         .group_by(Member.membership_status)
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
         role = request.form.get("role", "staff")

         if not username or not name or len(password) < 12 or role not in ("admin", "staff", "viewer"):
             flash(
                 "Provide valid details and a password of at least 12 characters.",
                 "danger"
             )

         elif User.query.filter_by(username=username).first():
             flash("Username already exists.", "danger")

         else:
             u = User(
                 username=username,
                 full_name=name,
                 role=role
             )
             u.set_password(password)

             db.session.add(u)
             db.session.flush()

             log("Create user", "User", u.id, username)

             db.session.commit()

             flash("Account created.", "success")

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
  u=db.get_or_404(User,uid); role=request.form.get("role",u.role); active=request.form.get("is_active")=="1"
  if role not in ("admin","staff","viewer"):
   flash("Invalid role selected.","danger")
  elif u.id==current_user.id and (not active or role!="admin"):
   flash("You cannot deactivate or demote your own administrator account.","danger")
  elif u.role=="admin" and (not active or role!="admin") and User.query.filter_by(role="admin",is_active=True).count()<=1:
   flash("At least one active administrator must remain.","danger")
  else:
   old=f"role={u.role}, active={u.is_active}"; u.role=role; u.is_active=active; log("Update user","User",u.id,f"{u.username}: {old} -> role={role}, active={active}"); db.session.commit(); flash("User account updated.","success")
  return redirect(url_for("users"))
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
         sh.append([
             getattr(m, x[1])
             for x in cols
         ])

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
 def forbidden(e): return render_template("error.html",code=403,message="You do not have permission."),403
 return app
def save_form(m):
 fields=["registered_business_name","business_sector","sub_sector","business_address","industry_type","organization_type","year_joined","registration_no","business_size","workforce_classification","official_representatives","representative_gender","position","telephone","fax","cellphone","email","alternate_representative","remarks"]
 for f in fields: setattr(m,f,request.form.get(f,"").strip() or None)
 m.membership_status=request.form.get("membership_status","Active")
app=create_app()
@app.cli.command("create-admin")
def create_admin():
 import getpass
 username=input("Username: ").strip(); name=input("Full name: ").strip(); password=getpass.getpass("Password (12+ chars): ")
 if len(password)<12: raise SystemExit("Password must be at least 12 characters")
 with app.app_context():
  if User.query.filter_by(username=username).first(): raise SystemExit("Username exists")
  u=User(username=username,full_name=name,role="admin"); u.set_password(password); db.session.add(u); db.session.commit(); print("Administrator created.")
if __name__=="__main__": app.run()
