import os
import re
import hmac
import time
import secrets
from datetime import datetime, timezone
from functools import wraps

import requests
from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

visitor_bp = Blueprint("visitor_intel", __name__)
_login_hits = {}
_last_purge = 0
_geo_cache = {}

def _config():
    return {
        "url": (os.environ.get("SUPABASE_URL") or "").rstrip("/"),
        "key": os.environ.get("SUPABASE_SERVICE_ROLE_KEY") or "",
        "password": os.environ.get("ADMIN_PASSWORD") or "",
    }

def _supabase_headers():
    cfg = _config()
    if not cfg["url"] or not cfg["key"]:
        raise RuntimeError("Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in Render.")
    return {
        "apikey": cfg["key"],
        "Authorization": "Bearer " + cfg["key"],
        "Content-Type": "application/json",
        "Prefer": "resolution=merge-duplicates,return=minimal",
    }

def _table_url():
    return _config()["url"] + "/rest/v1/visitor_sessions"

def _admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("sentinel_admin"):
            if request.path.startswith("/admin/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("visitor_intel.admin_login"))
        return fn(*args, **kwargs)
    return wrapped

def _rate_limited(ip):
    now = time.time()
    hits = [t for t in _login_hits.get(ip, []) if now - t < 300]
    if len(hits) >= 8:
        _login_hits[ip] = hits
        return True
    hits.append(now)
    _login_hits[ip] = hits
    return False

def _purge_expired():
    global _last_purge
    now = time.time()
    if now - _last_purge < 3600:
        return
    _last_purge = now
    try:
        from datetime import timedelta
        cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        requests.delete(_table_url(), headers=_supabase_headers(),
                        params={"last_seen": "lt." + cutoff}, timeout=8)
    except Exception:
        current_app.logger.exception("Sentinel retention cleanup failed")

def _client_ip():
    # Render's proxy is handled by ProxyFix in app.py; do not trust arbitrary
    # X-Forwarded-For values directly here.
    return request.remote_addr or "unknown"

def _geo(ip):
    # Cache approximate network geolocation so heartbeats do not repeatedly query the provider.
    cached = _geo_cache.get(ip)
    if cached and time.time() - cached[0] < 86400:
        return cached[1]
    try:
        import ipaddress
        parsed = ipaddress.ip_address(ip)
        if not parsed.is_global:
            return {}
        response = requests.get("https://ipwho.is/" + ip, timeout=3,
                                headers={"User-Agent": "Krypton-Sentinel/1.0"})
        data = response.json()
        if response.ok and data.get("success"):
            result = {
                "city": data.get("city"),
                "region": data.get("region"),
                "country": data.get("country"),
                "isp": (data.get("connection") or {}).get("isp"),
            }
            _geo_cache[ip] = (time.time(), result)
            return result
    except Exception:
        pass
    _geo_cache[ip] = (time.time(), {})
    return {}

def _device(ua):
    u = (ua or "").lower()
    if "ipad" in u or "tablet" in u:
        device = "Tablet"
    elif "mobi" in u or "iphone" in u or "android" in u:
        device = "Mobile"
    else:
        device = "Desktop"
    if "edg/" in u: browser = "Edge"
    elif "opr/" in u or "opera" in u: browser = "Opera"
    elif "firefox/" in u: browser = "Firefox"
    elif "chrome/" in u and "edg/" not in u: browser = "Chrome"
    elif "safari/" in u and "chrome/" not in u: browser = "Safari"
    else: browser = "Other / unknown"
    if "windows" in u: os_name = "Windows"
    elif "iphone" in u or "ipad" in u or "ios" in u: os_name = "iOS / iPadOS"
    elif "android" in u: os_name = "Android"
    elif "mac os" in u or "macintosh" in u: os_name = "macOS"
    elif "linux" in u: os_name = "Linux"
    else: os_name = "Other / unknown"
    return device, browser, os_name

@visitor_bp.route("/api/visitor", methods=["POST"])
def record_visitor():
    data = request.get_json(silent=True) or {}
    sid = str(data.get("session_id") or "")
    if not re.fullmatch(r"[a-f0-9-]{32,40}", sid, re.I):
        return jsonify({"error": "Invalid visitor session"}), 400
    ip = _client_ip()
    ua = request.headers.get("User-Agent", "")[:500]
    device, browser, os_name = _device(ua)
    record = {
        "session_id": sid,
        "ip_address": ip,
        "country": None,
        "region": None,
        "city": None,
        "isp": None,
        "device": device,
        "browser": browser,
        "operating_system": os_name,
        "user_agent": ua,
        "page": str(data.get("page") or "/")[:500],
        "referrer": str(data.get("referrer") or "")[:1000],
        "language": request.headers.get("Accept-Language", "")[:120],
        "first_seen": datetime.now(timezone.utc).isoformat(),
        "last_seen": datetime.now(timezone.utc).isoformat(),
    }
    record.update(_geo(ip))
    try:
        _purge_expired()
        headers = _supabase_headers()
        response = requests.post(_table_url() + "?on_conflict=session_id",
                                 headers=headers, json=record, timeout=8)
        if response.status_code not in (200, 201, 204):
            current_app.logger.error("Sentinel database write failed: %s", response.status_code)
            return jsonify({"error": "Visitor analytics storage is unavailable"}), 503
        return jsonify({"ok": True})
    except Exception:
        current_app.logger.exception("Sentinel visitor event failed")
        return jsonify({"error": "Visitor analytics is not configured"}), 503

@visitor_bp.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    cfg = _config()
    error = None
    if request.method == "POST":
        ip = _client_ip()
        if _rate_limited(ip):
            error = "Too many attempts. Wait five minutes and try again."
        elif not cfg["password"]:
            error = "Admin login is not configured. Add ADMIN_PASSWORD in Render."
        elif not secrets.compare_digest(str(request.form.get("csrf") or ""),
                                       str(session.get("csrf") or "")):
            error = "Session expired. Refresh and try again."
        elif hmac.compare_digest(str(request.form.get("password") or ""), cfg["password"]):
            session.clear()
            session["sentinel_admin"] = True
            session["csrf"] = secrets.token_urlsafe(24)
            session.permanent = True
            return redirect(url_for("visitor_intel.admin_dashboard"))
        else:
            error = "Incorrect password."
    if not session.get("csrf"):
        session["csrf"] = secrets.token_urlsafe(24)
    return render_template("admin_login.html", error=error, csrf=session["csrf"])

@visitor_bp.route("/admin/logout", methods=["POST"])
@_admin_required
def admin_logout():
    if not secrets.compare_digest(str(request.form.get("csrf") or ""),
                                   str(session.get("csrf") or "")):
        return "Invalid session token", 400
    session.clear()
    return redirect(url_for("visitor_intel.admin_login"))

@visitor_bp.route("/admin")
@_admin_required
def admin_dashboard():
    return render_template("sentinel_admin.html", csrf=session.get("csrf", ""))

@visitor_bp.route("/admin/api/visitors")
@_admin_required
def admin_visitors():
    try:
        _purge_expired()
        response = requests.get(
            _table_url(),
            headers=_supabase_headers(),
            params={"select": "session_id,ip_address,country,region,city,isp,device,browser,operating_system,page,referrer,language,first_seen,last_seen",
                    "order": "last_seen.desc", "limit": "200"},
            timeout=10,
        )
        if response.status_code != 200:
            current_app.logger.error("Sentinel database read failed: %s", response.status_code)
            return jsonify({"error": "Could not load visitor records. Check Supabase configuration."}), 503
        rows = response.json()
        now = datetime.now(timezone.utc)
        for row in rows:
            try:
                seen = datetime.fromisoformat((row.get("last_seen") or "").replace("Z", "+00:00"))
                row["online"] = (now - seen).total_seconds() <= 90
            except Exception:
                row["online"] = False
        return jsonify({"visitors": rows, "updated_at": now.isoformat()})
    except Exception:
        current_app.logger.exception("Sentinel dashboard read failed")
        return jsonify({"error": "Visitor analytics is not configured"}), 503


@visitor_bp.route("/privacy")
def privacy_notice():
    return render_template("sentinel_privacy.html",
                           contact_email=os.environ.get("PRIVACY_CONTACT_EMAIL", "Not configured"))
