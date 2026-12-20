from flask import Flask, request, jsonify, render_template
from email_validator import validate_email, EmailNotValidError
from email.parser import Parser
import hashlib, re, socket, urllib.request, urllib.parse, urllib.error, json, ipaddress, os

app = Flask(__name__)

DISPOSABLE_DOMAINS = {
    "10minutemail.com","guerrillamail.com","mailinator.com","tempmail.com",
    "temp-mail.org","yopmail.com","sharklasers.com","getnada.com",
    "trashmail.com","maildrop.cc","dispostable.com"
}
FREE_PROVIDERS = {
    "gmail.com":"Google Gmail","outlook.com":"Microsoft Outlook",
    "hotmail.com":"Microsoft Hotmail","live.com":"Microsoft Outlook",
    "icloud.com":"Apple iCloud","yahoo.com":"Yahoo Mail",
    "proton.me":"Proton Mail","protonmail.com":"Proton Mail",
    "gmx.com":"GMX","gmx.de":"GMX","web.de":"WEB.DE"
}
SOCIAL_TEMPLATES = {
    "GitHub":"https://github.com/{u}","GitLab":"https://gitlab.com/{u}",
    "Reddit":"https://www.reddit.com/user/{u}/","X":"https://x.com/{u}",
    "Instagram":"https://www.instagram.com/{u}/","TikTok":"https://www.tiktok.com/@{u}",
    "Pinterest":"https://www.pinterest.com/{u}/","Keybase":"https://keybase.io/{u}"
}

def dns_records(domain, record_type):
    try:
        import dns.resolver
        return [str(a).strip('"') for a in dns.resolver.resolve(domain, record_type, lifetime=5)]
    except Exception:
        return []

def name_hints(local):
    cleaned=re.sub(r"[^a-zA-Z0-9._-]+"," ",local)
    parts=[p for p in re.split(r"[._-]+|\s+",cleaned) if p and len(p)>1 and not p.isdigit()]
    if len(parts)>=2:
        return [{"first":parts[0].capitalize(),"last":parts[1].capitalize(),
                 "source":"email local-part heuristic","verified":False}]
    if len(parts)==1:
        return [{"username":parts[0],"source":"email local-part heuristic","verified":False}]
    return []

def github_lookup(email, username):
    queries=[f'"{email}"'] + ([username] if username else [])
    results=[]; seen=set()
    for query in queries:
        url="https://api.github.com/search/users?q="+urllib.parse.quote(query)
        req=urllib.request.Request(url,headers={
            "User-Agent":"email-osint-safe-checker/2.0",
            "Accept":"application/vnd.github+json"
        })
        try:
            with urllib.request.urlopen(req,timeout=8) as r:
                data=json.loads(r.read().decode())
            for u in data.get("items",[])[:10]:
                login=u.get("login")
                if login and login not in seen:
                    seen.add(login)
                    results.append({"login":login,"profile":u.get("html_url"),"avatar":u.get("avatar_url")})
        except Exception:
            pass
    return {"available":True,"total_count":len(results),"users":results[:15]}

def public_gravatar(email):
    digest=hashlib.md5(email.strip().lower().encode()).hexdigest()
    url=f"https://www.gravatar.com/avatar/{digest}?d=404"
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"email-osint-safe-checker/2.0"})
        with urllib.request.urlopen(req,timeout=6) as r:
            return {"found":r.status==200,"url":url}
    except urllib.error.HTTPError as e:
        return {"found":False,"url":url,"status":e.code}
    except Exception:
        return {"found":False,"url":url}

def rdap_domain(domain):
    url="https://rdap.org/domain/"+urllib.parse.quote(domain)
    req=urllib.request.Request(url,headers={"User-Agent":"email-osint-safe-checker/2.0","Accept":"application/rdap+json"})
    try:
        with urllib.request.urlopen(req,timeout=8) as r:
            data=json.loads(r.read().decode())
        events={}
        for ev in data.get("events",[]):
            if ev.get("eventAction") in {"registration","expiration","last changed"}:
                events[ev.get("eventAction")]=ev.get("eventDate")
        registrars=[]
        for ent in data.get("entities",[]):
            if "registrar" in ent.get("roles",[]):
                for item in ent.get("vcardArray",[None,[]])[1]:
                    if item and item[0]=="fn": registrars.append(item[3])
        return {"available":True,"handle":data.get("handle"),"status":data.get("status",[]),
                "events":events,"registrar":registrars[:3]}
    except Exception as e:
        return {"available":False,"error":str(e)}

def check_domain(domain):
    out={"domain":domain,"resolves":False,"disposable":domain.lower() in DISPOSABLE_DOMAINS,
         "provider":FREE_PROVIDERS.get(domain.lower(),"Custom / business domain"),
         "mx":[],"a":[],"aaaa":[],"txt":[],"spf":[],"dmarc":[]}
    try:
        socket.gethostbyname(domain); out["resolves"]=True
    except socket.gaierror: pass
    try:
        import dns.resolver
        ans=dns.resolver.resolve(domain,"MX",lifetime=5)
        out["mx"]=sorted([{"priority":int(a.preference),"host":str(a.exchange).rstrip(".")} for a in ans],
                         key=lambda x:x["priority"])
    except Exception: pass
    out["a"]=dns_records(domain,"A")[:10]
    out["aaaa"]=dns_records(domain,"AAAA")[:10]
    out["txt"]=dns_records(domain,"TXT")[:20]
    out["spf"]=[x for x in out["txt"] if x.lower().startswith("v=spf1")]
    out["dmarc"]=dns_records("_dmarc."+domain,"TXT")[:10]
    return out

def public_searches(email,username,domain):
    qe=urllib.parse.quote('"'+email+'"')
    qu=urllib.parse.quote('"'+username+'"') if username else ""
    qd=urllib.parse.quote("site:"+domain)
    return {
        "exact_email_google":f"https://www.google.com/search?q={qe}",
        "exact_email_bing":f"https://www.bing.com/search?q={qe}",
        "username_google":f"https://www.google.com/search?q={qu}" if qu else None,
        "domain_google":f"https://www.google.com/search?q={qd}",
        "social_username":{n:u.format(u=urllib.parse.quote(username)) for n,u in SOCIAL_TEMPLATES.items()} if username else {}
    }

def risk_score(d,g,gh):
    score=0; reasons=[]
    if d["disposable"]: score+=35; reasons.append("Disposable-email domain detected")
    if not d["resolves"]: score+=25; reasons.append("Domain does not resolve")
    if not d["mx"]: score+=20; reasons.append("No MX records returned")
    if d["dmarc"]: score=max(0,score-5)
    if d["spf"]: score=max(0,score-5)
    if g.get("found"): reasons.append("Public Gravatar profile exists")
    if gh.get("total_count",0): reasons.append("Public GitHub results found")
    label="Low" if score<20 else "Medium" if score<50 else "High"
    return {"score":min(100,score),"label":label,"reasons":reasons}

USERNAME_PLATFORMS = {
    "GitHub": "https://github.com/{}",
    "GitLab": "https://gitlab.com/{}",
    "Reddit": "https://www.reddit.com/user/{}/",
    "Keybase": "https://keybase.io/{}"
}

def check_username_profiles(username):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,39}", username):
        return {"error": "Invalid username format"}
    results = []
    for platform, template in USERNAME_PLATFORMS.items():
        url = template.format(urllib.parse.quote(username))
        req = urllib.request.Request(url, headers={"User-Agent":"DxeSafeHome/2.0"})
        try:
            with urllib.request.urlopen(req, timeout=6) as response:
                results.append({"platform":platform,"status":"reachable","url":url,"http_status":response.status})
        except urllib.error.HTTPError as error:
            status = "not_found" if error.code == 404 else "unknown"
            results.append({"platform":platform,"status":status,"url":url,"http_status":error.code})
        except Exception:
            results.append({"platform":platform,"status":"unknown","url":url,"http_status":None})
    return {"username":username,"results":results,
            "note":"Reachability is not proof of account ownership."}


@app.get("/api/web-search")
def web_search():
    query=(request.args.get("q") or "").strip()
    if not query:
        return jsonify({"error":"Enter a search query."}),400
    if len(query)>300:
        return jsonify({"error":"Search query must be 300 characters or fewer."}),400
    api_key=os.environ.get("BRAVE_API_KEY")
    if not api_key:
        return jsonify({"error":"Live search is not configured yet. Add BRAVE_API_KEY in Render Environment."}),503
    params=urllib.parse.urlencode({"q":query,"count":5,"country":"DE","search_lang":"en"})
    url="https://api.search.brave.com/res/v1/web/search?"+params
    req=urllib.request.Request(url,headers={
        "Accept":"application/json",
        "X-Subscription-Token":api_key,
        "User-Agent":"DxeIntelligence/1.0"
    })
    try:
        with urllib.request.urlopen(req,timeout=15) as response:
            data=json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code==429:
            return jsonify({"error":"Search provider rate limit or credit limit reached. Check your Brave Search API plan."}),429
        if e.code in (401,403):
            return jsonify({"error":"Brave Search rejected the API key or the key is not enabled for Web Search."}),502
        return jsonify({"error":"Brave Search returned an HTTP error.","provider_status":e.code}),502
    except Exception:
        return jsonify({"error":"Could not connect to the live search provider. Try again shortly."}),502

    web=(data.get("web") or {}).get("results") or []
    results=[]
    for item in web[:5]:
        results.append({
            "title":str(item.get("title") or "Untitled")[:300],
            "url":item.get("url"),
            "description":str(item.get("description") or "")[:900],
            "age":item.get("age"),
            "source":item.get("profile",{}).get("long_name") if isinstance(item.get("profile"),dict) else None
        })
    return jsonify({
        "query":query,"results":results,"count":len(results),
        "source":"Brave Search",
        "note":"Live public web results. Search results can be incomplete or inaccurate; open the source pages to verify claims."
    })


@app.get("/api/username-check")
def username_check():
    username=(request.args.get("username") or "").strip()
    if not username: return jsonify({"error":"Username required"}),400
    result=check_username_profiles(username)
    if "error" in result: return jsonify(result),400
    return jsonify(result)

@app.post("/api/header-analyze")
def header_analyze():
    raw=(request.get_json(silent=True) or {}).get("headers","")
    if not isinstance(raw,str) or not raw.strip():
        return jsonify({"error":"Paste email headers first."}),400
    if len(raw)>50000:
        return jsonify({"error":"Headers are too large. Maximum size is 50 KB."}),413
    try:
        msg=Parser().parsestr(raw, headersonly=True)
        received=msg.get_all("Received",[])[:20]
        auth=msg.get_all("Authentication-Results",[]) + msg.get_all("ARC-Authentication-Results",[])
        fields={}
        for key in ("From","To","Reply-To","Return-Path","Subject","Date","Message-ID"):
            value=msg.get(key)
            if value: fields[key]=str(value)[:1000]
        auth_summary=[]
        for item in auth[:10]:
            safe=re.sub(r"(?i)(\b(?:smtp\.mailfrom|header\.from|header\.i)=)[^;\s]+",r"\1[redacted]",str(item))
            auth_summary.append(safe[:2000])
        return jsonify({
            "success":True,
            "headers":fields,
            "received_hops":[str(x)[:2000] for x in received],
            "authentication_results":auth_summary,
            "counts":{"received_hops":len(received),"authentication_headers":len(auth)},
            "notes":[
                "Header values are supplied by the sender's mail path and may be forged.",
                "SPF, DKIM and DMARC results are meaningful only when added by a trusted receiving mail server.",
                "This tool does not identify the sender or prove account ownership."
            ]
        })
    except Exception:
        return jsonify({"error":"Could not parse these headers. Paste the raw message headers and try again."}),400


def ip_intelligence(raw_ip):
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return {"error":"Enter a valid IPv4 or IPv6 address."}, 400
    if not ip.is_global:
        return {"error":"For safety, only public internet IP addresses can be checked."}, 400

    result = {"ip":str(ip), "version":ip.version, "geolocation":None, "rdap":None}
    # Approximate IP geolocation and network information; never an exact-device location.
    try:
        url = "https://ipwho.is/" + urllib.parse.quote(str(ip))
        req = urllib.request.Request(url, headers={"User-Agent":"DxeIntelligence/1.0"})
        with urllib.request.urlopen(req, timeout=8) as response:
            data = json.loads(response.read().decode())
        if data.get("success"):
            conn = data.get("connection") or {}
            tz = data.get("timezone") or {}
            result["geolocation"] = {
                "city":data.get("city"), "region":data.get("region"),
                "country":data.get("country"), "country_code":data.get("country_code"),
                "latitude":data.get("latitude"), "longitude":data.get("longitude"),
                "timezone":tz.get("id"), "isp":conn.get("isp"),
                "organization":conn.get("org"), "asn":conn.get("asn"),
                "security":data.get("security") or {}
            }
        else:
            result["geolocation_error"] = data.get("message","Lookup unavailable")
    except Exception:
        result["geolocation_error"] = "Geolocation provider unavailable."

    try:
        url = "https://rdap.org/ip/" + urllib.parse.quote(str(ip))
        req = urllib.request.Request(url, headers={"User-Agent":"DxeIntelligence/1.0","Accept":"application/rdap+json"})
        with urllib.request.urlopen(req, timeout=8) as response:
            data = json.loads(response.read().decode())
        entities = []
        for ent in data.get("entities",[]):
            roles = ent.get("roles",[])
            if any(role in roles for role in ("registrant","administrative","technical")):
                entities.extend([v[3] for v in ent.get("vcardArray",[None,[]])[1] if v and len(v)>3 and v[0]=="fn"])
        result["rdap"] = {
            "name":data.get("name"), "handle":data.get("handle"),
            "start_address":data.get("startAddress"), "end_address":data.get("endAddress"),
            "country":data.get("country"), "status":data.get("status",[]),
            "entities":entities[:5]
        }
    except Exception:
        result["rdap_error"] = "IP registration data unavailable."
    result["note"] = "IP geolocation is approximate and may identify a network provider or gateway, not a person's physical location."
    return result, 200

@app.get("/api/breach-check")
def breach_check():
    raw=(request.args.get("email") or "").strip()
    if not raw:
        return jsonify({"error":"Email address required."}),400
    try:
        info=validate_email(raw,check_deliverability=False)
        email=info.normalized
    except EmailNotValidError as e:
        return jsonify({"error":str(e)}),400

    url="https://api.xposedornot.com/v1/check-email/"+urllib.parse.quote(email,safe="")
    req=urllib.request.Request(url,headers={
        "User-Agent":"Mozilla/5.0 (compatible; DxeIntelligence/1.0)",
        "Accept":"application/json"
    })
    try:
        with urllib.request.urlopen(req,timeout=15) as response:
            data=json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code==404:
            return jsonify({"email":email,"found":False,"breaches":[],"source":"XposedOrNot",
                            "source_url":"https://xposedornot.com/","note":"No match was returned by this source. This does not prove the address has never been exposed."})
        if e.code==429:
            retry=e.headers.get("Retry-After")
            return jsonify({"error":"XposedOrNot rate limit reached. Try again later.",
                            "provider_status":429,"retry_after":retry}),429
        return jsonify({"error":"XposedOrNot returned an HTTP error.",
                        "provider_status":e.code}),502
    except urllib.error.URLError as e:
        reason=getattr(e,"reason",None)
        return jsonify({"error":"Dxe could not connect to XposedOrNot.",
                        "provider_detail":str(reason)[:180]}),502
    except Exception as e:
        return jsonify({"error":"Unexpected breach-provider response.",
                        "provider_detail":type(e).__name__+": "+str(e)[:140]}),502

    raw_breaches=data.get("breaches") or data.get("exposedBreaches") or []
    names=[]
    if isinstance(raw_breaches,list):
        for item in raw_breaches:
            if isinstance(item,str):
                names.append(item)
            elif isinstance(item,list):
                names.extend(str(x) for x in item if isinstance(x,str))
            elif isinstance(item,dict):
                name=item.get("breachName") or item.get("name") or item.get("breachID")
                if name: names.append(str(name))
    names=list(dict.fromkeys(names))
    return jsonify({
        "email":email,"found":bool(names),
        "breaches":[{"name":name} for name in names],
        "source":"XposedOrNot","source_url":"https://xposedornot.com/",
        "note":"Results reflect this provider's indexed breach corpus, not every breach ever recorded. A match does not mean the account is currently compromised. No passwords or raw leaked records are displayed."
    })


@app.get("/api/ip-check")
def ip_check():
    raw=(request.args.get("ip") or "").strip()
    if not raw: return jsonify({"error":"IP address required"}),400
    result,status=ip_intelligence(raw)
    return jsonify(result),status

@app.get("/api/domain-check")
def domain_check():
    raw=(request.args.get("domain") or "").strip().lower().rstrip(".")
    if not raw: return jsonify({"error":"Domain required"}),400
    if len(raw)>253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",raw):
        return jsonify({"error":"Enter a valid domain name, without https:// or a page path."}),400
    return jsonify({"domain":check_domain(raw),"rdap":rdap_domain(raw),
                    "note":"DNS and registration data describe the domain, not the identity or trustworthiness of its owner."})

@app.route("/")
def index(): return render_template("index.html")

@app.get("/api/check")
def api_check():
    raw=(request.args.get("email") or "").strip()
    if not raw: return jsonify({"error":"Missing email parameter"}),400
    try:
        info=validate_email(raw,check_deliverability=False); email=info.normalized
    except EmailNotValidError as e:
        return jsonify({"email":raw,"valid":False,"error":str(e)}),400
    local,domain=email.rsplit("@",1)
    hints=name_hints(local)
    username=(hints[0].get("username") if hints and "username" in hints[0]
              else (hints[0].get("first","")+"."+hints[0].get("last","")).strip(".") if hints else local)
    d=check_domain(domain); g=public_gravatar(email); gh=github_lookup(email,username)
    return jsonify({
        "email":email,"valid":True,"local_part":local,"domain":d,
        "rdap":rdap_domain(domain),"name_hints":hints,"gravatar":g,
        "github_public_search":gh,"public_search_links":public_searches(email,username,domain),
        "risk":risk_score(d,g,gh),
        "notes":["Identity/name hints are unverified leads, not proof of identity.",
                 "Only public information and public APIs are checked.",
                 "No passwords, private account data, credential stuffing, login bypasses, or private breach records are queried."]
    })

if __name__=="__main__":
    app.run(host="0.0.0.0",port=5000,debug=False)
