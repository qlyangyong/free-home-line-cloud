#!/usr/bin/env python3
"""Cloud patrol for free-home-line: check exit, rebind when dead, publish YAML to a secret Gist.

State lives in the Gist (state.json: creds + screen results). The Gist is unlisted and its
raw URLs are the phone subscription URL; treat them as credentials.
"""
import json, os, subprocess, sys, time, urllib.request, urllib.error, re

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import screen

STATE_DIR = os.environ.get("FHL_STATE_DIR", os.path.join(HERE, "state"))
os.makedirs(STATE_DIR, exist_ok=True)
CREDS_PATH = os.path.join(STATE_DIR, "creds.json")
RESULTS_PATH = os.path.join(STATE_DIR, "screen-results.json")
CANDS_PATH = os.path.join(STATE_DIR, "candidates.json")
LOG_PATH = os.path.join(STATE_DIR, "patrol-log.jsonl")
OUT_DIR = os.path.join(STATE_DIR, "out")
os.makedirs(OUT_DIR, exist_ok=True)

screen.CREDS = CREDS_PATH
screen.RESULTS = RESULTS_PATH
screen.CANDS = CANDS_PATH
screen.LOG = LOG_PATH
screen.HERE = STATE_DIR  # write_configs -> STATE_DIR/out

GIST_TOKEN = os.environ.get("GIST_TOKEN", "")
GIST_ID = os.environ.get("GIST_ID", "")
UA = "free-home-line-cloud/1.0"

DC_HUBS = {"Fremont", "Hillsboro", "Elk Grove Village", "Richardson", "Ashburn", "Santa Clara",
           "San Jose (geoname 5392171)", "Tukwila", "Plano", "Huntley", "Cedar Knolls"}


def log(event, **kw):
    rec = {"t": screen.now_iso(), "event": event, **kw}
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(json.dumps(rec, ensure_ascii=False), flush=True)


def load_json(path, default=None):
    for enc in ("utf-8", "gbk"):
        try:
            with open(path, encoding=enc) as f:
                return json.load(f)
        except FileNotFoundError:
            return default
        except Exception:
            continue
    return default


def save_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


# ---------------- Gist state/subscription ----------------
def gist_request(method, url, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "token " + token,
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": UA,
    })
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def gist_load():
    if not (GIST_TOKEN and GIST_ID):
        return None
    try:
        g = gist_request("GET", f"https://api.github.com/gists/{GIST_ID}", GIST_TOKEN)
        files = g.get("files") or {}
        st = None
        if "state.json" in files and files["state.json"].get("content"):
            st = json.loads(files["state.json"]["content"])
        return st, files
    except Exception as e:
        log("gist_load_err", error=str(e)[:200])
        return None


def gist_save(files):
    if not (GIST_TOKEN and GIST_ID):
        log("gist_skip", reason="no GIST_TOKEN/GIST_ID")
        return False
    try:
        gist_request("PATCH", f"https://api.github.com/gists/{GIST_ID}", GIST_TOKEN,
                     {"files": {k: {"content": v} for k, v in files.items()}})
        log("gist_saved", files=list(files))
        return True
    except Exception as e:
        log("gist_save_err", error=str(e)[:300])
        return False


# ---------------- probes / gates ----------------
def probe_exit(w, tries=3, timeout=40):
    host, hp, tok = w["proxy_host"], w["http_proxy_port"], w["auth_token"]
    for i in range(tries):
        ip = screen.egress_ip(host, hp, tok, timeout=timeout)
        if ip and ip != screen.BLOCKED:
            return ip
        time.sleep(4)
    return None


def ippure_via(host, http_port, tok):
    px = ["--proxy", f"http://{host}:{http_port}", "--proxy-user", f"{tok}:"]
    try:
        p = subprocess.run(["curl", "-s", "-m", "30"] + px + ["https://my.ippure.com/v1/info"],
                           capture_output=True, text=True, timeout=45)
        d = json.loads(p.stdout)
        return {"fraud_score": d.get("fraudScore"), "is_residential": d.get("isResidential"),
                "is_broadcast": d.get("isBroadcast"), "ip": d.get("ip")}
    except Exception as e:
        return {"error": str(e)[:120]}


def ip2location(ip):
    try:
        req = urllib.request.Request(f"https://api.ip2location.io/?ip={ip}",
                                     headers={"User-Agent": screen.UA})
        with urllib.request.urlopen(req, timeout=20) as r:
            d = json.loads(r.read().decode())
        return {"is_proxy": d.get("is_proxy"), "proxy_type": d.get("proxy_type"),
                "country_code": d.get("country_code"), "as_name": d.get("as_name") or d.get("as")}
    except Exception as e:
        return {"error": str(e)[:120]}


def reorder_candidates():
    d = load_json(CANDS_PATH)
    if not d:
        return

    def key(x):
        city = (x.get("location") or {}).get("city") or ""
        grp = 2 if city in DC_HUBS else (1 if not city else 0)
        return (grp, x.get("tier", 99), -(x.get("estimated_bytes_per_second") or 0))

    d["providers"].sort(key=key)
    save_json(CANDS_PATH, d)


def verify_passer(rec):
    """Create proxy for candidate, run IPPure via proxy + IP2Location direct, update rec."""
    r = screen.create_proxy(rec["provider_client_id"])
    if r.get("error") or not r.get("client_id"):
        rec["verify_error"] = (r.get("error") or {}).get("message", "create failed")
        return False
    pcr = r["proxy_config_result"]
    host, hp, tok = pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"]
    ip = screen.egress_ip(host, hp, tok, timeout=45)
    ipd = ippure_via(host, hp, tok)
    ip2 = ip2location(rec.get("exit_ip") or ip or "")
    screen.remove_proxy(r["client_id"])
    rec["ippure"] = ipd
    rec["ip2location"] = ip2
    rec["verify_egress"] = ip
    fs = ipd.get("fraud_score")
    ok = (ip == rec.get("exit_ip") and isinstance(fs, (int, float)) and fs <= 10
          and ipd.get("is_residential") is not False and ip2.get("is_proxy") is not True
          and (rec.get("ip_api") or {}).get("countryCode") == "US")
    log("verify", ip=rec.get("exit_ip"), ippure=fs, residential=ipd.get("is_residential"),
        ip2_is_proxy=ip2.get("is_proxy"), ok=ok)
    time.sleep(13)
    return ok


def verify_token_form(w):
    th = w["auth_token"].lower() + "." + w["proxy_host"]
    url = f"https://{th}:{w['https_proxy_port']}"
    try:
        p = subprocess.run(["curl", "-s", "-m", "35", "-x", url, "https://api.ipify.org?format=json"],
                           capture_output=True, text=True, timeout=45)
        ip = json.loads(p.stdout).get("ip")
        return ip
    except Exception:
        return None


def bind(cand):
    pid = cand["provider_client_id"]
    r = screen.create_proxy(pid)
    if r.get("error") or not r.get("client_id"):
        log("bind_create_fail", pid=pid, err=r.get("error"))
        return None
    proxy_client = r["client_id"]
    pcr = r["proxy_config_result"]
    host, hp, tok = pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"]
    ip1, t1 = screen.egress_test3(host, hp, tok)
    if not ip1:
        log("bind_unstable1", pid=pid, tests=t1)
        screen.remove_proxy(proxy_client)
        return None
    log("bind_wait", pid=pid, ip=ip1, wait_s=30)
    time.sleep(30)
    ip2, t2 = screen.egress_test3(host, hp, tok)
    if ip2 != ip1:
        log("bind_unstable2", pid=pid, tests=t2)
        screen.remove_proxy(proxy_client)
        return None
    spd = screen.speed_test(host, hp, tok)
    port = pcr["https_proxy_port"]
    winner = {
        "provider_client_id": pid, "proxy_client_id": proxy_client,
        "exit_ip": ip1, "hostname": screen.rdns(ip1),
        "ip_api": cand.get("ip_api") or screen.ip_api(ip1),
        "ping0": cand.get("ping0") or {},
        "scamalytics": cand.get("scamalytics") or {},
        "ippure": cand.get("ippure") or {},
        "ip2location": cand.get("ip2location") or {},
        "stability": {"t0": t1, "t30s": t2},
        "speed": spd,
        "proxy_host": host, "https_proxy_port": port,
        "http_proxy_port": hp, "https_proxy_url": pcr["https_proxy_url"],
        "auth_token": tok, "finalized_at": screen.now_iso(),
    }
    winner["auth_form_ip"] = verify_token_form(winner)
    log("bind_ok", ip=ip1, speed=spd, auth_form_ip=winner["auth_form_ip"])
    return winner


def yaml_content(w):
    screen.write_configs(w)
    info = w.get("ip_api") or {}
    CITY_CN = {"Oklahoma City": "俄克拉荷马城", "Reseda": "雷西达"}
    # write_configs wrote a file in STATE_DIR/out; read the newest .yaml
    files = [os.path.join(OUT_DIR, f) for f in os.listdir(OUT_DIR) if f.endswith(".yaml")]
    files.sort(key=os.path.getmtime)
    if not files:
        return None
    with open(files[-1], encoding="utf-8") as f:
        return f.read()


def main():
    st = None
    files = {}
    g = gist_load()
    if g:
        st, files = g
    if st and st.get("creds"):
        creds = st["creds"]
        results = st.get("results") or []
        save_json(CREDS_PATH, creds)
        save_json(RESULTS_PATH, results)
    else:
        creds = load_json(CREDS_PATH)
        if not creds:
            log("fatal", reason="no state in gist and no local creds")
            sys.exit(2)
        results = load_json(RESULTS_PATH, []) or []
    w = creds.get("winner")
    if not w:
        log("fatal", reason="no winner in state")
        sys.exit(2)

    ip = probe_exit(w)
    log("probe", expected=w.get("exit_ip"), got=ip)
    if ip and ip == w.get("exit_ip"):
        log("HEALTHY", ip=ip, city=(w.get("ip_api") or {}).get("city"))
        # first run: make sure subscription exists
        if GIST_TOKEN and GIST_ID and "home-line.yaml" not in files:
            y = yaml_content(w)
            if y:
                gist_save({"home-line.yaml": y, "state.json": json.dumps({"creds": creds, "results": results}, ensure_ascii=False)})
        return 0

    log("DOWN", old_ip=w.get("exit_ip"), rebinding=True)
    # release stale clients (free plan allows one active exit)
    try:
        screen.cleanup_proxies()
    except Exception as e:
        log("cleanup_err", error=str(e)[:200])

    # fresh enumeration, residential-first
    screen.enum()
    reorder_candidates()
    screen.screen(max_candidates=90, want_passers=4)
    results = load_json(RESULTS_PATH, []) or []
    passers = [r for r in results if r.get("round2_pass") and r.get("exit_ip") != w.get("exit_ip")]
    passers.sort(key=lambda r: ((r.get("ippure") or {}).get("fraud_score", 99),
                                (r.get("scamalytics") or {}).get("fraud_score", 99),
                                -(r.get("est_bps") or 0)))
    log("candidates_after_screen", passers=[r.get("exit_ip") for r in passers])
    good = []
    for rec in passers:
        if rec.get("ippure", {}).get("fraud_score") is not None and rec.get("ip2location"):
            ok = True  # already verified in a previous run
        else:
            ok = verify_passer(rec)
        if ok:
            good.append(rec)
        save_json(RESULTS_PATH, results)
        if len(good) >= 2:
            break
    log("verified_passers", ips=[r.get("exit_ip") for r in good])
    for cand in good:
        nw = bind(cand)
        if nw:
            creds["winner"] = nw
            save_json(CREDS_PATH, creds)
            y = yaml_content(nw)
            state = json.dumps({"creds": creds, "results": results}, ensure_ascii=False)
            gist_save({"home-line.yaml": y or "", "state.json": state})
            log("REBOUND", ip=nw["exit_ip"], city=(nw.get("ip_api") or {}).get("city"),
                isp=(nw.get("ip_api") or {}).get("isp"), speed=nw.get("speed"))
            return 0
    save_json(CREDS_PATH, creds)
    gist_save({"state.json": json.dumps({"creds": creds, "results": results}, ensure_ascii=False)})
    log("ALL_DOWN", note="no clean stable exit found; standards not lowered")
    return 1


if __name__ == "__main__":
    sys.exit(main() or 0)
