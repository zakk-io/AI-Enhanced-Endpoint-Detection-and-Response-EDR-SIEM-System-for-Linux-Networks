"""Server-rendered dashboard page. The page itself is static HTML; all
data comes from the existing /api/* JSON endpoints via JS (static/js/dashboard.js).
"""

from flask import Blueprint, render_template, session

from app.auth import login_required

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/", methods=["GET"])
@dashboard_bp.route("/dashboard", methods=["GET"])
@login_required
def show_dashboard():
    return render_template("dashboard.html", user_email=session.get("user_email", ""))
