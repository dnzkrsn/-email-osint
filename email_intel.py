"""
Email Intelligence module for Dxe Intelligence.

Passive, public-source checks only. One request returns one report:
validity, domain health, type flags, domain registration, public profile
signals, breach exposure (names only) and an explainable risk score.

Register in app.py:
    from email_intel import email_bp
    app.register_blueprint(email_bp)
"""
import hashlib
import re
import time
import difflib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote

import dns.exception
import dns.resolver
import requests
from flask import Blueprint, jsonify, request

email_bp = Blueprint("email_intel", __name__)

HTTP_TIMEOUT = 6
HEADERS = {"User-Agent": "Krypton/1.0 (+https://email-osint-5sw4.onrender.com; public-source OSINT)", "Accept": "application/json"}

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")

FREE_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "icloud.com", "me.com", "aol.com", "proton.me",
    "protonmail.com", "gmx.com", "gmx.de", "gmx.net", "web.de", "t-online.de",
    "mail.com", "zoho.com", "yandex.com", "fastmail.com", "tutanota.com",
}
# Starter list. Swap in a maintained list (e.g. the open-source
# "disposable-email-domains" project) for production use.
DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "temp-mail.org", "yopmail.com", "trashmail.com", "sharklasers.com",
    "getnada.com", "dispostable.com", "maildrop.cc", "throwawaymail.com",
    "fakeinbox.com", "mintemail.com", "mohmal.com", "emailondeck.com",
}
ROLE_ACCOUNTS = {
    "admin", "administrator", "info", "contact", "support", "sales", "billing",
    "help", "hello", "office", "noreply", "no-reply", "postmaster", "webmaster",
    "abuse", "security", "hr", "jobs", "careers", "press", "marketing", "team",
}
COMMON_DOMAINS = sorted(FREE_PROVIDERS)
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "smtp"]

_resolver = dns.resolver.Resolver()
_resolver.timeout = 3
_resolver.lifetime = 4


# ---------------------------------------------------------------- helpers
def _dns(name, rtype):
    """Return list of record strings, or None on lookup failure."""
    try:
        answers = _resolver.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, Exception):
        return None
    out = []
    for r in answers:
        if rtype == "TXT":
            out.append(b"".join(r.strings).decode("utf-8", "replace"))
        else:
            out.append(r.to_text())
    return out


def _item(label, value, status=None, link=None):
    d = {"label": label, "value": value}
    if status:
        d["status"] = status
    if link and link.startswith("https://"):
        d["link"] = link
    return d


def _check(cid, title, status, items, source, points=None, summary=None):
    return {
        "id": cid, "title": title, "status": status, "items": items,
        "source": source, "points": points or [], "summary": summary or "",
    }


# ----------------------------------------------------------------- checks
def check_type(local, domain):
    items, points = [], []
    base = local.split("+")[0].lower()
    free = domain in FREE_PROVIDERS
    disposable = domain in DISPOSABLE
    role = base in ROLE_ACCOUNTS
    alias = "+" in local

    items.append(_item("Provider type", "Free / consumer mailbox" if free else "Custom or corporate domain", "info"))
    items.append(_item("Disposable domain", "Yes" if disposable else "No", "bad" if disposable else "ok"))
    items.append(_item("Role account", f"Yes ({base}@)" if role else "No", "warn" if role else "ok"))
    items.append(_item("Plus-address alias", f"Yes (real mailbox: {base}@{domain})" if alias else "No", "info" if alias else "ok"))

    if disposable:
        points.append((30, "Domain is a known disposable email service"))
    if role:
        points.append((5, "Role account rather than a personal mailbox"))

    status = "bad" if disposable else ("warn" if role else "ok")
    return _check("type", "Type flags", status, items, "Built-in lists", points)


def check_validity(local, domain):
    items, points = [], []
    mx = _dns(domain, "MX")
    status = "ok"

    if mx is None:
        items.append(_item("MX records", "DNS lookup failed or timed out", "warn"))
        status = "warn"
    elif mx:
        hosts = sorted(m.split()[-1].rstrip(".").lower() for m in mx)
        items.append(_item("MX records", ", ".join(hosts[:5]), "ok"))
    else:
        a = _dns(domain, "A")
        if a:
            items.append(_item("MX records", "None. Mail would fall back to the domain's A record", "warn"))
            points.append((15, "No MX records (implicit A-record fallback only)"))
            status = "warn"
        else:
            items.append(_item("MX records", "None, and the domain does not resolve", "bad"))
            points.append((50, "Domain cannot receive email (no MX, no A record)"))
            status = "bad"

    items.append(_item("Syntax", "Valid", "ok"))

    suggestion = None
    if domain not in COMMON_DOMAINS:
        m = difflib.get_close_matches(domain, COMMON_DOMAINS, n=1, cutoff=0.85)
        suggestion = m[0] if m else None
    if suggestion:
        items.append(_item("Possible typo", f"Did you mean {local}@{suggestion}?", "warn"))
        points.append((10, f"Domain looks like a typo of {suggestion}"))
        status = "warn" if status == "ok" else status

    return _check("validity", "Validity", status, items, "DNS (MX / A)", points)


def check_domain_health(domain):
    items, points = [], []
    txt = _dns(domain, "TXT")
    dmarc = _dns(f"_dmarc.{domain}", "TXT")
    ns = _dns(domain, "NS")

    spf = [t for t in (txt or []) if t.lower().startswith("v=spf1")]
    if spf:
        policy = "soft fail (~all)" if "~all" in spf[0] else "hard fail (-all)" if "-all" in spf[0] else "neutral / permissive"
        items.append(_item("SPF", f"Present, {policy}", "ok"))
    elif txt is None:
        items.append(_item("SPF", "Lookup failed", "warn"))
    else:
        items.append(_item("SPF", "Not found", "warn"))
        points.append((5, "No SPF record on the domain"))

    d = [t for t in (dmarc or []) if t.lower().startswith("v=dmarc1")]
    if d:
        m = re.search(r"p=(\w+)", d[0], re.I)
        pol = (m.group(1).lower() if m else "unknown")
        items.append(_item("DMARC", f"Present, policy: {pol}", "ok" if pol in ("quarantine", "reject") else "warn"))
    elif dmarc is None:
        items.append(_item("DMARC", "Lookup failed", "warn"))
    else:
        items.append(_item("DMARC", "Not found", "warn"))
        points.append((8, "No DMARC record on the domain"))

    found = []
    for sel in DKIM_SELECTORS:
        r = _dns(f"{sel}._domainkey.{domain}", "TXT")
        if r:
            found.append(sel)
    items.append(_item("DKIM", f"Found for selector: {', '.join(found)}" if found else "Not found on common selectors (other selectors may exist)", "ok" if found else "info"))

    if ns:
        items.append(_item("Nameservers", ", ".join(sorted(n.rstrip(".").lower() for n in ns)[:4]), "info"))

    bad = any(i.get("status") == "warn" for i in items)
    return _check("domain", "Domain health", "warn" if bad else "ok", items, "DNS (TXT / NS)", points)


def _rdap(domain):
    parts = domain.split(".")
    for i in range(0, min(3, len(parts) - 1)):
        cand = ".".join(parts[i:])
        try:
            r = requests.get(f"https://rdap.org/domain/{cand}", headers=HEADERS, timeout=HTTP_TIMEOUT, allow_redirects=True)
        except requests.RequestException:
            return None
        if r.status_code == 200:
            return cand, r.json()
        if r.status_code not in (404, 400):
            return None
    return None


def check_registration(domain):
    res = _rdap(domain)
    if not res:
        return _check("registration", "Domain registration", "info",
                      [_item("RDAP", "No public registration data returned for this domain", "info")], "RDAP")
    cand, data = res
    items, points = [], []
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if e.get("eventDate")}

    status = "ok"
    created = events.get("registration")
    if created:
        try:
            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - dt).days
            years = age / 365.25
            label = f"{created[:10]} ({years:.1f} years old)" if age > 365 else f"{created[:10]} ({age} days old)"
            st = "ok"
            if age < 30:
                st, status = "bad", "bad"
                points.append((25, "Domain registered less than 30 days ago"))
            elif age < 180:
                st, status = "warn", "warn"
                points.append((10, "Domain registered less than 6 months ago"))
            items.append(_item("Registered", label, st))
        except ValueError:
            items.append(_item("Registered", created[:10], "info"))
    if events.get("expiration"):
        items.append(_item("Expires", events["expiration"][:10], "info"))

    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            try:
                vcard = ent["vcardArray"][1]
                name = next(v[3] for v in vcard if v[0] == "fn")
                items.append(_item("Registrar", name, "info"))
            except (KeyError, StopIteration, IndexError):
                pass
            break

    st_list = data.get("status", [])
    if st_list:
        items.append(_item("Status", ", ".join(st_list[:3]), "info"))
    if cand != domain:
        items.append(_item("Looked up as", cand, "info"))
    return _check("registration", "Domain registration", status, items, "RDAP", points)


def check_public_profile(email):
    h = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    items = []
    try:
        r = requests.get(f"https://gravatar.com/avatar/{h}?d=404", headers=HEADERS, timeout=HTTP_TIMEOUT)
        if r.status_code == 200:
            items.append(_item("Gravatar", "Public Gravatar found", "info", f"https://gravatar.com/{h}"))
        elif r.status_code == 404:
            items.append(_item("Gravatar", "None found", "ok"))
        else:
            items.append(_item("Gravatar", "Check unavailable", "warn"))
    except requests.RequestException:
        items.append(_item("Gravatar", "Check unavailable", "warn"))
    return _check("profile", "Public profile signals", "info", items, "Gravatar")


def check_breaches(email):
    items, points = [], []
    try:
        r = requests.get(
            f"https://api.xposedornot.com/v1/check-email/{quote(email)}",
            headers={"User-Agent": "Krypton/1.0 (+https://email-osint-5sw4.onrender.com)", "Accept": "application/json", "Accept": "application/json"},
            timeout=HTTP_TIMEOUT + 4,
        )
    except requests.RequestException:
        return _check("breach", "Breach exposure", "warn", [_item("XposedOrNot", "Service unreachable. Try again later", "warn")], "XposedOrNot")

    if r.status_code == 404:
        return _check("breach", "Breach exposure", "ok", [_item("Known breaches", "None found in indexed notifications", "ok")], "XposedOrNot")
    if r.status_code != 200:
        detail = (f"Provider denied this request (HTTP {r.status_code}). "
                  "The public email endpoint is documented as unauthenticated; "
                  "a 403 may indicate provider-side filtering of the hosting IP or request.")
        items = [_item("XposedOrNot", detail, "warn",
                       "https://github.com/XposedOrNot/XposedOrNot-API")]
        items.append(_item("Manual provider check", "Open XposedOrNot", "info",
                           "https://xposedornot.com/"))
        return _check("breach", "Breach exposure", "warn", items, "XposedOrNot API")

    try:
        raw = r.json().get("breaches", [])
    except ValueError:
        raw = []
    names = []
    for b in raw:
        names.extend(b if isinstance(b, list) else [b])
    names = sorted({str(n) for n in names})

    if not names:
        return _check("breach", "Breach exposure", "ok", [_item("Known breaches", "None found in indexed notifications", "ok")], "XposedOrNot")

    items.append(_item("Breaches found", str(len(names)), "bad" if len(names) >= 5 else "warn"))
    items.append(_item("Names only", ", ".join(names[:40]) + (" …" if len(names) > 40 else ""), "info"))
    points.append((min(15, 3 + len(names)), f"Appears in {len(names)} known breach notification(s)"))
    return _check("breach", "Breach exposure", "bad" if len(names) >= 5 else "warn", items, "XposedOrNot", points)


def check_social_search(email):
    """Build public search-engine links; never infer private account registration."""
    platforms = [
        ("Instagram", "instagram.com"),
        ("TikTok", "tiktok.com"),
        ("Facebook", "facebook.com"),
        ("X", "x.com"),
        ("Reddit", "reddit.com"),
        ("Discord", "discord.com"),
        ("YouTube", "youtube.com"),
        ("LinkedIn", "linkedin.com"),
        ("GitHub", "github.com"),
    ]
    items = [
        _item("How to interpret", "These are public search links, not confirmation that an account uses this email.", "info"),
        _item("Exact email web search", "Open public search results", "info",
              "https://www.google.com/search?q=" + quote('"' + email + '"')),
    ]
    for name, site in platforms:
        query = 'site:' + site + ' "' + email + '"'
        link = "https://www.google.com/search?q=" + quote(query)
        items.append(_item(name, "Search public indexed pages (not verified)", "info", link))
    items.append(_item("Confidence", "Unverified until a public page explicitly connects the email and profile.", "info"))
    return _check("social", "Public social-account search", "info", items,
                  "Google public web index")


# -------------------------------------------------------------- aggregate
def build_report(email, include_breaches=True):
    local, domain = email.rsplit("@", 1)
    jobs = {
        "validity": lambda: check_validity(local, domain),
        "type": lambda: check_type(local, domain),
        "domain": lambda: check_domain_health(domain),
        "registration": lambda: check_registration(domain),
        "profile": lambda: check_public_profile(email),
        "social": lambda: check_social_search(email),
    }
    if include_breaches:
        jobs["breach"] = lambda: check_breaches(email)

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {k: pool.submit(fn) for k, fn in jobs.items()}
        results = {}
        for k, f in futures.items():
            try:
                results[k] = f.result(timeout=20)
            except Exception:
                results[k] = _check(k, k.title(), "warn", [_item("Error", "This check failed", "warn")], "-")

    order = ["validity", "type", "domain", "registration", "profile", "social", "breach"]
    checks = [results[k] for k in order if k in results]

    reasons = [(p, why) for c in checks for p, why in c["points"]]
    score = min(100, sum(p for p, _ in reasons))
    verdict = "Low risk" if score < 20 else "Medium risk" if score < 50 else "High risk"
    flags = []
    for c in checks:
        for it in c["items"]:
            if it.get("status") in ("bad", "warn") and it["label"] in (
                "Disposable domain", "Role account", "Possible typo", "MX records", "Registered", "Breaches found"
            ):
                flags.append(f'{it["label"]}: {it["value"]}')

    for c in checks:
        c.pop("points", None)

    return {
        "email": email,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "score": score,
            "verdict": verdict,
            "reasons": [{"points": p, "reason": why} for p, why in sorted(reasons, reverse=True)],
            "flags": flags[:6],
        },
        "checks": checks,
        "notice": "Public, passive sources only. Risk score is an indicator, not a verdict. Use only for lawful, authorized purposes.",
    }


# ------------------------------------------------------------- rate limit
_hits = {}


def _limited(ip, limit=15, window=60):
    now = time.time()
    hits = [t for t in _hits.get(ip, []) if now - t < window]
    if len(hits) >= limit:
        _hits[ip] = hits
        return True
    hits.append(now)
    _hits[ip] = hits
    return False


@email_bp.route("/api/email/report", methods=["POST"])
def email_report():
    ip = (request.headers.get("X-Forwarded-For", request.remote_addr or "") or "").split(",")[0].strip()
    data = request.get_json(silent=True) or {}
    bulk = bool(data.get("bulk"))
    if _limited(f"{ip}:bulk" if bulk else ip, limit=60 if bulk else 15):
        return jsonify(error="Too many requests. Wait a minute and try again."), 429

    email = str(data.get("email", "")).strip()
    if "@" not in email or len(email) > 254:
        return jsonify(error="Enter a valid email address, like person@example.com."), 400

    local, _, domain = email.rpartition("@")
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return jsonify(error="That domain name isn't valid."), 400
    if not LOCAL_RE.match(local) or local.startswith(".") or local.endswith(".") or ".." in local or not DOMAIN_RE.match(domain):
        return jsonify(error="That email address isn't formatted correctly."), 400

    normalized = f"{local}@{domain}"
    return jsonify(build_report(normalized, include_breaches=bool(data.get("include_breaches", True))))