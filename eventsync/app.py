"""EventSync - Live Workshop Check-In (Flask)."""
import hashlib
import logging
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFError, CSRFProtect
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # python-dotenv optional
    pass

db = SQLAlchemy()
csrf = CSRFProtect()
LOCK = threading.Lock()          # serialises critical sections in one process
TOKEN_TTL_SECONDS = 600
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"   # no 0/O/1/I confusion
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
log = logging.getLogger("eventsync")


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def rand(n):
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


# ----------------------------------------------------------------- models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(12), nullable=False)  # participant/checker/organizer
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    __table_args__ = (db.CheckConstraint(
        "role in ('participant','checker','organizer')"),)


class Event(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    event_date = db.Column(db.Date, nullable=False)


class WorkshopSession(db.Model):
    __tablename__ = "workshop_session"
    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.Integer, db.ForeignKey("event.id"), nullable=False)
    title = db.Column(db.String(80), nullable=False)
    capacity = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    __table_args__ = (db.CheckConstraint("capacity > 0"),)


class Registration(db.Model):
    """A participant's seat in a session. `code` is the permanent participant
    code; `token_hash` is the short-lived check-in token (stored hashed)."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    session_id = db.Column(db.Integer, db.ForeignKey("workshop_session.id"),
                           nullable=False)
    code = db.Column(db.String(12), unique=True, nullable=False)
    token_hash = db.Column(db.String(64), index=True)
    token_expires_at = db.Column(db.DateTime)
    revoked = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    __table_args__ = (db.UniqueConstraint("user_id", "session_id"),)
    user = db.relationship("User")
    workshop = db.relationship("WorkshopSession")


class Checkin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    # UNIQUE => database itself prevents a double count
    registration_id = db.Column(db.Integer, db.ForeignKey("registration.id"),
                                unique=True, nullable=False)
    session_id = db.Column(db.Integer, db.ForeignKey("workshop_session.id"),
                           nullable=False)
    checked_by = db.Column(db.String(20), nullable=False)
    checked_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class AuditEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, default=utcnow, nullable=False)
    actor = db.Column(db.String(20), nullable=False)
    action = db.Column(db.String(40), nullable=False)
    target = db.Column(db.String(60))
    old_state = db.Column(db.String(60))
    new_state = db.Column(db.String(60))
    result = db.Column(db.String(30), nullable=False)


def audit(actor, action, target, old, new, result, commit=True):
    db.session.add(AuditEntry(actor=actor, action=action, target=target,
                              old_state=old, new_state=new, result=result))
    if commit:
        db.session.commit()


# ------------------------------------------------------------------- auth
def current_user():
    uid = session.get("uid")
    return db.session.get(User, uid) if uid else None


def login_required(*roles):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            user = current_user()
            if not user:
                if request.path.startswith("/api/"):
                    return jsonify(error="Login required."), 401
                return redirect(url_for("login"))
            if roles and user.role not in roles:
                audit(user.username, "forbidden", request.path, "-", "-", "denied")
                abort(403)
            g.user = user
            return f(*a, **kw)
        return wrapper
    return deco


def home_for(user):
    return {"participant": "participant", "checker": "checker",
            "organizer": "organizer"}[user.role]


# ----------------------------------------------------------- check-in core
def process_checkin(raw_token, session_id, actor):
    """Returns (http_status, payload). Idempotent: a repeated scan of an
    already-checked-in code never changes the count."""
    token = (raw_token or "").strip().upper()
    if not token or not isinstance(session_id, int):
        return 400, {"status": "invalid_input", "message": "Enter a code and pick a session."}
    ws = db.session.get(WorkshopSession, session_id)
    if not ws:
        audit(actor, "checkin", f"session:{session_id}", "-", "-", "invalid_session")
        return 404, {"status": "invalid_session", "message": "That session does not exist."}

    with LOCK:
        reg = Registration.query.filter_by(token_hash=hash_token(token)).first()
        if not reg:
            audit(actor, "checkin", f"session:{ws.id}", "-", "-", "invalid_code")
            return 404, {"status": "invalid_code", "message": "Code not recognised."}
        target = f"reg:{reg.id}"
        if reg.revoked:
            audit(actor, "checkin", target, "revoked", "revoked", "revoked")
            return 403, {"status": "revoked", "message": "This code was revoked."}
        if reg.session_id != ws.id:
            audit(actor, "checkin", target, "-", "-", "wrong_session")
            return 409, {"status": "wrong_session",
                         "message": "Code belongs to a different session."}
        if Checkin.query.filter_by(registration_id=reg.id).first():
            # Idempotent: already counted once; even if token has expired since.
            audit(actor, "checkin", target, "checked_in", "checked_in", "duplicate_ignored")
            return 200, {"status": "already_checked_in",
                         "message": f"{reg.user.username} was already checked in (not counted again)."}
        if not reg.token_expires_at or reg.token_expires_at < utcnow():
            audit(actor, "checkin", target, "not_checked_in", "not_checked_in", "expired")
            return 410, {"status": "expired", "message": "Code expired. Ask for a new one."}
        used = Checkin.query.filter_by(session_id=ws.id).count()
        if used >= ws.capacity:
            audit(actor, "checkin", target, "not_checked_in", "not_checked_in", "session_full")
            return 409, {"status": "session_full", "message": "Session is full."}
        db.session.add(Checkin(registration_id=reg.id, session_id=ws.id, checked_by=actor))
        audit(actor, "checkin", target, "not_checked_in", "checked_in", "accepted", commit=False)
        try:
            db.session.commit()
        except IntegrityError:       # DB-level backstop for racing writers
            db.session.rollback()
            audit(actor, "checkin", target, "checked_in", "checked_in", "duplicate_ignored")
            return 200, {"status": "already_checked_in",
                         "message": "Already checked in (not counted again)."}
        return 200, {"status": "checked_in",
                     "message": f"Welcome, {reg.user.username}! Check-in recorded."}


def parse_session_form(form):
    title = (form.get("title") or "").strip()
    try:
        capacity = int(form.get("capacity", ""))
    except ValueError:
        return None, None, "Capacity must be a whole number."
    if not 3 <= len(title) <= 80:
        return None, None, "Title must be 3-80 characters."
    if not 1 <= capacity <= 500:
        return None, None, "Capacity must be between 1 and 500."
    return title, capacity, None


# ------------------------------------------------------------------ app
def create_app(config=None):
    app = Flask(__name__)
    base = os.path.abspath(os.path.dirname(__file__))
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "DATABASE_URL", "sqlite:///" + os.path.join(base, "eventsync.db")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)
    logging.basicConfig(level=logging.INFO)
    db.init_app(app)
    csrf.init_app(app)
    with app.app_context():
        db.create_all()
        if not User.query.first():
            seed()

    @app.context_processor
    def inject_user():
        return {"user": current_user(), "ttl_min": TOKEN_TTL_SECONDS // 600}

    # ---- errors (safe pages, no stack traces / secrets) ----
    def err(code, title, msg):
        if request.path.startswith("/api/"):
            return jsonify(error=msg, message=msg), code
        return render_template("error.html", code=code, title=title, msg=msg), code

    app.register_error_handler(403, lambda e: err(403, "Permission denied", "You are not allowed to do that."))
    app.register_error_handler(404, lambda e: err(404, "Not found", "That page does not exist."))
    app.register_error_handler(405, lambda e: err(405, "Not allowed", "Method not allowed."))
    app.register_error_handler(CSRFError, lambda e: err(400, "Form expired", "Security token missing or expired. Reload and retry."))

    @app.errorhandler(500)
    def server_error(e):
        db.session.rollback()
        log.error("Unhandled server error on %s", request.path)
        return err(500, "Something went wrong", "Please try again.")

    # ---- auth ----
    @app.get("/")
    def index():
        user = current_user()
        return redirect(url_for(home_for(user)) if user else url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            u = User.query.filter_by(username=request.form.get("username", "").strip()).first()
            if u and check_password_hash(u.password_hash, request.form.get("password", "")):
                session.clear()
                session["uid"] = u.id
                audit(u.username, "login", "-", "-", "-", "ok")
                return redirect(url_for(home_for(u)))
            log.info("failed login attempt")
            flash("Invalid username or password.", "error")
        return render_template("login.html")

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if request.method == "POST":
            name = request.form.get("username", "").strip()
            pw = request.form.get("password", "")
            if not USERNAME_RE.match(name):
                flash("Username: 3-20 letters, digits or underscore. Use a nickname, not your real name.", "error")
            elif len(pw) < 8:
                flash("Password must be at least 8 characters.", "error")
            else:
                db.session.add(User(username=name, role="participant",
                                    password_hash=generate_password_hash(pw)))
                try:
                    db.session.commit()
                    flash("Account created. Please log in.", "ok")
                    return redirect(url_for("login"))
                except IntegrityError:
                    db.session.rollback()
                    flash("That username is taken.", "error")
        return render_template("signup.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # ---- participant ----
    @app.get("/participant")
    @login_required("participant")
    def participant():
        regs = {r.session_id: r for r in Registration.query.filter_by(user_id=g.user.id)}
        taken = dict(db.session.query(Registration.session_id, func.count(Registration.id))
                     .filter(Registration.revoked.is_(False))
                     .group_by(Registration.session_id).all())
        done = {c.registration_id for c in Checkin.query.all()}
        rows = []
        for s in WorkshopSession.query.order_by(WorkshopSession.id):
            reg = regs.get(s.id)
            rows.append(dict(s=s, reg=reg, left=s.capacity - taken.get(s.id, 0),
                             checked_in=bool(reg and reg.id in done)))
        return render_template("participant.html", rows=rows, ttl=TOKEN_TTL_SECONDS)

    @app.post("/participant/register/<int:sid>")
    @login_required("participant")
    def register_session(sid):
        ws = db.session.get(WorkshopSession, sid) or abort(404)
        with LOCK:
            if Registration.query.filter_by(user_id=g.user.id, session_id=sid).first():
                flash("You are already registered for that session.", "error")
            elif Registration.query.filter_by(session_id=sid, revoked=False).count() >= ws.capacity:
                audit(g.user.username, "register", f"session:{sid}", "-", "-", "session_full")
                flash("Sorry, that session is full.", "error")
            else:
                db.session.add(Registration(user_id=g.user.id, session_id=sid,
                                            code="WS-" + rand(6)))
                audit(g.user.username, "register", f"session:{sid}", "none", "registered",
                      "accepted", commit=False)
                try:
                    db.session.commit()
                    flash("Registered!", "ok")
                except IntegrityError:
                    db.session.rollback()
                    flash("Could not register. Try again.", "error")
        return redirect(url_for("participant"))

    @app.post("/participant/token/<int:rid>")
    @login_required("participant")
    def issue_token(rid):
        reg = db.session.get(Registration, rid)
        if not reg or reg.user_id != g.user.id:
            audit(g.user.username, "issue_token", f"reg:{rid}", "-", "-", "denied")
            abort(403)
        if reg.revoked:
            flash("Your registration was revoked. See the organizer.", "error")
        elif Checkin.query.filter_by(registration_id=reg.id).first():
            flash("You are already checked in.", "error")
        else:
            token = rand(8)
            reg.token_hash = hash_token(token)
            reg.token_expires_at = utcnow() + timedelta(seconds=TOKEN_TTL_SECONDS)
            audit(g.user.username, "issue_token", f"reg:{reg.id}", "-", "token_active", "accepted")
            flash(f"{token}", "token")
        return redirect(url_for("participant"))

    # ---- checker ----
    @app.get("/checker")
    @login_required("checker", "organizer")
    def checker():
        return render_template("checker.html", sessions=WorkshopSession.query.all())

    @app.post("/api/checkin")
    @login_required("checker", "organizer")
    def api_checkin():
        data = request.get_json(silent=True) or {}
        sid = data.get("session_id")
        status, payload = process_checkin(data.get("token"), sid if isinstance(sid, int) else None,
                                          g.user.username)
        if status >= 400:
            log.info("checkin rejected: %s", payload["status"])
        return jsonify(payload), status

    # ---- live dashboard ----
    @app.get("/dashboard")
    @login_required("checker", "organizer")
    def dashboard():
        return render_template("dashboard.html", sessions=WorkshopSession.query.all())

    @app.get("/api/summary")
    @login_required("checker", "organizer")
    def api_summary():
        sid = request.args.get("session_id", type=int)
        q = request.args.get("q", "").strip()[:40]
        sessions = []
        for s in WorkshopSession.query.order_by(WorkshopSession.id):
            reg_n = Registration.query.filter_by(session_id=s.id, revoked=False).count()
            ci_n = Checkin.query.filter_by(session_id=s.id).count()
            sessions.append(dict(id=s.id, title=s.title, capacity=s.capacity,
                                 registered=reg_n, checked_in=ci_n,
                                 seats_left=max(s.capacity - reg_n, 0)))
        query = (db.session.query(Checkin, Registration, User, WorkshopSession)
                 .join(Registration, Checkin.registration_id == Registration.id)
                 .join(User, Registration.user_id == User.id)
                 .join(WorkshopSession, Checkin.session_id == WorkshopSession.id))
        if sid:
            query = query.filter(Checkin.session_id == sid)
        if q:
            like = f"%{q}%"
            query = query.filter(or_(User.username.ilike(like), Registration.code.ilike(like)))
        rows = query.order_by(Checkin.checked_at.desc()).limit(50).all()
        checkins = [dict(time=c.checked_at.strftime("%H:%M:%S"), session=w.title,
                         user=u.username, code=r.code, by=c.checked_by)
                    for c, r, u, w in rows]
        return jsonify(sessions=sessions, checkins=checkins,
                       total_checked_in=Checkin.query.count(),
                       server_time=utcnow().isoformat() + "Z")

    # ---- organizer ----
    @app.get("/organizer")
    @login_required("organizer")
    def organizer():
        sid = request.args.get("session_id", type=int)
        q = request.args.get("q", "").strip()[:40]
        query = (db.session.query(Registration, User, WorkshopSession)
                 .join(User, Registration.user_id == User.id)
                 .join(WorkshopSession, Registration.session_id == WorkshopSession.id))
        if sid:
            query = query.filter(Registration.session_id == sid)
        if q:
            like = f"%{q}%"
            query = query.filter(or_(User.username.ilike(like), Registration.code.ilike(like)))
        return render_template(
            "organizer.html",
            sessions=WorkshopSession.query.order_by(WorkshopSession.id).all(),
            regs=query.order_by(Registration.id.desc()).limit(100).all(),
            done={c.registration_id for c in Checkin.query.all()},
            audits=AuditEntry.query.order_by(AuditEntry.id.desc()).limit(30).all(),
            sid=sid, q=q)

    @app.post("/organizer/session")
    @login_required("organizer")
    def create_session():
        title, cap, error = parse_session_form(request.form)
        if error:
            flash(error, "error")
        else:
            db.session.add(WorkshopSession(event_id=Event.query.first().id, title=title, capacity=cap))
            audit(g.user.username, "create_session", title, "none", f"cap={cap}", "accepted")
            flash("Session created.", "ok")
        return redirect(url_for("organizer"))

    @app.post("/organizer/session/<int:sid>")
    @login_required("organizer")
    def update_session(sid):
        ws = db.session.get(WorkshopSession, sid) or abort(404)
        title, cap, error = parse_session_form(request.form)
        with LOCK:
            regs = Registration.query.filter_by(session_id=sid, revoked=False).count()
            if error:
                flash(error, "error")
            elif cap < regs:
                flash(f"Capacity cannot be below current registrations ({regs}).", "error")
            else:
                old = f"{ws.title}/cap={ws.capacity}"
                ws.title, ws.capacity = title, cap
                audit(g.user.username, "update_session", f"session:{sid}", old,
                      f"{title}/cap={cap}", "accepted")
                flash("Session updated.", "ok")
        return redirect(url_for("organizer"))

    @app.post("/organizer/revoke/<int:rid>")
    @login_required("organizer")
    def revoke(rid):
        reg = db.session.get(Registration, rid) or abort(404)
        with LOCK:
            if Checkin.query.filter_by(registration_id=rid).first():
                flash("Cannot revoke: already checked in.", "error")
            elif reg.revoked:
                flash("Already revoked.", "error")
            else:
                reg.revoked = True
                reg.token_hash = None
                audit(g.user.username, "revoke", f"reg:{rid}", "active", "revoked", "accepted")
                flash("Registration revoked.", "ok")
        return redirect(url_for("organizer"))

    return app


def seed():
    """Synthetic demo data only."""
    from datetime import date
    for name, pw, role in [("organizer", "organizer123", "organizer"),
                           ("checker", "checker123", "checker"),
                           ("alice", "alice123!", "participant"),
                           ("bob", "bob12345", "participant"),
                           ("carol", "carol123", "participant")]:
        db.session.add(User(username=name, role=role, password_hash=generate_password_hash(pw)))
    ev = Event(name="Campus Tech Fest", event_date=date.today())
    db.session.add(ev)
    db.session.flush()
    for title, cap in [("Intro to Flask", 3), ("Git Basics", 5), ("Web Security", 2)]:
        db.session.add(WorkshopSession(event_id=ev.id, title=title, capacity=cap))
    db.session.commit()


app = create_app()


@app.cli.command("reset-db")
def reset_db():
    """Drop everything and reseed demo data."""
    db.drop_all()
    db.create_all()
    seed()
    print("Database reset and seeded.")


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", threaded=True)
