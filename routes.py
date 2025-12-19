import os
import logging
from logging.handlers import RotatingFileHandler
from functools import wraps

import bleach
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.exc import IntegrityError
from flask import (
    Blueprint, render_template, redirect, url_for,
    flash, request, abort, current_app, session
)
from app import db
from app.models import User
from app.forms import LoginForm, RegisterForm, ChangePasswordForm

main = Blueprint("main", __name__)

def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("main.login"))
        return f(*args, **kwargs)
    return wrapped

def role_required(role):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            user = User.query.get(session.get("user_id"))
            if not user or user.role != role:
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator

def get_logger():
    logger = logging.getLogger("security")
    if not logger.handlers:
        os.makedirs("logs", exist_ok=True)
        handler = RotatingFileHandler(
            "logs/security.log",
            maxBytes=1_000_000,
            backupCount=5
        )
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s | "
        )
        handler.setFormatter(formatter)
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
        logger.propagate = False
    return logger

def fernet():
    key = current_app.config["BIO_ENC_KEY"]
    return Fernet(key.encode() if isinstance(key, str) else key)

def encrypt_bio(text):
    if not text:
        return ""
    return fernet().encrypt(text.encode()).decode()

def decrypt_bio(text):
    if not text:
        return ""
    try:
        return fernet().decrypt(text.encode()).decode()
    except InvalidToken:
        return ""

ALLOWED_TAGS = ["b", "i", "u", "em", "strong", "a", "p", "ul", "ol", "li", "br"]
ALLOWED_ATTRS = {"a": ["href", "title"]}

@main.route("/")
def home():
    return render_template("home.html")

@main.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    logger = get_logger()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if not user or not user.check_password(form.password.data):
            logger.warning(
                f"Login failed | ip={request.remote_addr} "
                f"user_id=unknown endpoint={request.path}"
            )
            flash("Invalid credentials", "error")
            return render_template("login.html", form=form)
        session.clear()
        session["user_id"] = user.id
        logger.info(
            f"Login successful | ip={request.remote_addr} "
            f"user_id={user.id} endpoint={request.path}"
        )
        if user.role == "admin":
            return redirect(url_for("main.admin"))
        elif user.role == "moderator":
            return redirect(url_for("main.moderator"))
        else:
            return redirect(url_for("main.dashboard"))
    return render_template("login.html", form=form)

@main.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out successfully", "info")
    return redirect(url_for("main.login"))

@main.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        clean_bio = bleach.clean(
            form.bio.data,
            tags=ALLOWED_TAGS,
            attributes=ALLOWED_ATTRS,
            protocols=["http", "https", "mailto"],
            strip=True
        )
        user = User(
            username=form.username.data,
            role="user",
            bio=encrypt_bio(clean_bio)
        )
        user.set_password(form.password.data)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("An account with this email already exists", "error")
            return render_template("register.html", form=form)
        flash("Account created", "success")
        return redirect(url_for("main.login"))

    return render_template("register.html", form=form)

@main.route("/dashboard")
@login_required
def dashboard():
    user = User.query.get(session.get("user_id"))
    return render_template(
        "dashboard.html",
        username=user.username,
        bio=decrypt_bio(user.bio)
    )

@main.route("/admin")
@login_required
@role_required("admin")
def admin():
    return render_template("admin.html")

@main.route("/moderator")
@login_required
@role_required("moderator")
def moderator():
    return render_template("moderator.html")

@main.route("/user-dashboard")
@login_required
@role_required("user")
def user_dashboard():
    user = User.query.get(session.get("user_id"))
    return render_template("user_dashboard.html", username=user.username)

@main.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    form = ChangePasswordForm()
    logger = get_logger()
    user = User.query.get(session.get("user_id"))
    if form.validate_on_submit():
        if not user.check_password(form.current_password.data):
            flash("Current password incorrect", "error")
            return render_template("change_password.html", form=form)
        if user.username.lower() in form.new_password.data.lower():
            flash("Password must not contain email", "error")
            return render_template("change_password.html", form=form)
        user.set_password(form.new_password.data)
        db.session.commit()
        logger.info(
            f"Password changed | ip={request.remote_addr} "
            f"user_id={user.id} endpoint={request.path}"
        )
        flash("Password updated", "success")
        return redirect(url_for("main.dashboard"))
    return render_template("change_password.html", form=form)

@main.app_errorhandler(403)
def forbidden(error):
    return render_template("403.html"), 403

@main.app_errorhandler(404)
def not_found(error):
    return render_template("404.html"), 404

@main.app_errorhandler(500)
def server_error(error):
    return render_template("500.html"), 500