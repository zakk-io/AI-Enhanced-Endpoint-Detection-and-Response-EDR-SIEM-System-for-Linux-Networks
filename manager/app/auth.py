"""Simple session-based authentication for the dashboard."""

from functools import wraps

from flask import Blueprint, redirect, render_template, request, session, url_for

auth_bp = Blueprint("auth", __name__)

_ADMIN_EMAIL = "admin@gmail.com"
_ADMIN_PASSWORD = "password"


def login_required(f):
    @wraps(f)
    def _wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("auth.login", next=request.path))
        return f(*args, **kwargs)
    return _wrapped


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("dashboard.show_dashboard"))

    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if email == _ADMIN_EMAIL and password == _ADMIN_PASSWORD:
            session.permanent = True
            session["logged_in"] = True
            session["user_email"] = email
            next_url = request.args.get("next") or url_for("dashboard.show_dashboard")
            return redirect(next_url)
        error = "Invalid email or password."

    return render_template("login.html", error=error)


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
