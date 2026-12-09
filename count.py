#!/usr/bin/env python3
"""Batch search counter. One search-page request per query, with a polite gap; result = how many listings the page shows.

PRIVACY (this repository is public, so its run logs and artifacts are readable by anyone):
  * The queries arrive ENCRYPTED (Fernet, key = repository secret YC_KEY) in the dispatch input `payload`; the script reads the payload from the
    event file, so it is not even echoed in the log.
  * The result is encrypted with the same key and uploaded as a 1-day artifact. Only the key holder can read either.
  * Nothing that came out of the payload or off a page is ever printed: logs carry counts and exception class names only.
Limits (enforced here): <= 10 queries a dispatch, <= 300 queries in any rolling 24 h (sum of q=N in this workflow's run names), one try per request, a block
(HTTP 202/403/429/503 or a bot-check page) stops the whole batch at once with no retry.
"""
import datetime as dt, json, logging, math, os, random, re, sys, time, urllib.request

MAX_QUERIES = 10
MAX_QUERY_CHARS = 200
DAILY_QUERY_CAP = 300
START_CUTOFF_S = 120.0
MAX_CONSECUTIVE_ERRORS = 3
HTTP_TIMEOUT = 8.0
GAP_S = 1.5
PAGE_SIZE = 50
TITLE_MAX = 120
SCHEMA = 1
OUT_NAME = "result.bin"
WORKFLOW_FILE = "yahoo-count.yml"
BLOCK_STATUSES = (202, 403, 429, 503)
BOT = re.compile(r"captcha|datadome|just a moment|cf-chl", re.I)
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
SEARCH_URL = "https://auctions.yahoo.co.jp/search/search"
REQUEST_ID_RX = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
RUN_NAME_RX = re.compile(r"\bq=(\d+)\b")
UTC = dt.timezone.utc


class Refused(Exception):
    pass


class Blocked(Exception):
    pass


# ---------------- crypto ----------------
def fernet(key):
    from cryptography.fernet import Fernet
    if not key or not str(key).strip():
        raise Refused("no key")
    try:
        return Fernet(str(key).strip().encode())
    except Exception:  # best-effort: any malformed key is the same refusal; the key itself is never printed
        raise Refused("key is not a valid key")


def decrypt_payload(token, key, ttl=6 * 3600):
    from cryptography.fernet import InvalidToken
    try:
        raw = fernet(key).decrypt(str(token).strip().encode(), ttl=ttl)
        return json.loads(raw.decode("utf-8"))
    except Refused:
        raise
    except (InvalidToken, ValueError):
        raise Refused("payload cannot be decrypted (wrong key, altered or too old)")


def encrypt_result(obj, key):
    return fernet(key).encrypt(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


# ---------------- input checks ----------------
def clean_request_id(rid):
    rid = str(rid or "").strip()
    if not REQUEST_ID_RX.match(rid):
        raise Refused("request_id must be 1-48 characters of A-Z a-z 0-9 . _ -")
    return rid


def clean_queries(q, n_declared=None):
    if not isinstance(q, list) or not q:
        raise Refused("queries must be a non-empty list")
    out = []
    for x in q:
        if not isinstance(x, str):
            raise Refused("every query must be a string")
        s = " ".join(x.split())
        if not s or len(s) > MAX_QUERY_CHARS:
            raise Refused("a query is empty or too long")
        if s not in out:
            out.append(s)
    if len(out) > MAX_QUERIES:
        raise Refused(f"{len(out)} queries; the limit is {MAX_QUERIES} per dispatch")
    if n_declared is not None and str(n_declared).strip() != str(len(out)):
        raise Refused(f"n={n_declared} does not match the {len(out)} distinct queries")
    return out


# ---------------- the daily cap (GitHub API with the workflow's own read-only token) ----------------
def _parse(s):
    return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))


def api_get(path, token):
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "count-guard"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8"))


def queries_used_24h(repo, token, now, this_run_id=None, get=api_get, max_pages=12):
    """Sum of q=N over this workflow's runs of the last 24 h that did not fail. Fails closed: a full last page (more runs than we read) refuses."""
    since = now - dt.timedelta(hours=24)
    used = 0
    for page in range(1, max_pages + 1):
        d = get(f"/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs?created=%3E%3D{since:%Y-%m-%dT%H:%M:%SZ}&per_page=100&page={page}", token)
        rs = d.get("workflow_runs") or []
        for r in rs:
            if this_run_id and str(r.get("id")) == str(this_run_id):
                continue
            if r.get("conclusion") in ("failure", "cancelled", "skipped", "timed_out", "startup_failure"):
                continue
            m = RUN_NAME_RX.search(str(r.get("display_title") or r.get("name") or ""))
            used += int(m.group(1)) if m else MAX_QUERIES
        if len(rs) < 100:
            return used
    raise Refused("more runs in 24 h than the guard reads")


# ---------------- the search ----------------
def _iso(v):
    s = str(v or "").strip()
    if not s:
        return ""
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone(dt.timedelta(hours=9)))
    return t.astimezone(UTC).isoformat(timespec="seconds")


def slim_row(it):
    aid = str(it.get("auctionId") or "").strip()
    if not aid or aid == "None":
        return None
    flea = bool(it.get("isFleamarketItem"))
    price, buy = it.get("price"), it.get("buyNowPrice")
    return {"id": aid, "t": str(it.get("title") or "").strip()[:TITLE_MAX],
            "p": int(price) if isinstance(price, (int, float)) else None,
            "b": int(buy) if isinstance(buy, (int, float)) and buy else None,
            "e": "" if flea else _iso(it.get("endTime")),
            "u": (f"https://paypayfleamarket.yahoo.co.jp/item/{aid}" if flea else f"https://auctions.yahoo.co.jp/jp/auction/{aid}"), "f": 1 if flea else 0}


def check_block(status, text, need="__NEXT_DATA__"):
    if status in BLOCK_STATUSES:
        raise Blocked(f"HTTP {status}")
    head = text[:3000]
    if "Just a moment" in head or ("captcha" in head.lower() and need not in text):
        raise Blocked(f"HTTP {status} bot check")
    if need not in text and BOT.search(text[:200000]):
        raise Blocked(f"HTTP {status} bot check")


def parse_page(status, text):
    """-> (raw_n, rows). 404 = no hits. Raises Blocked on a refusal / bot check, ValueError on a page it cannot read."""
    if status == 404:
        return 0, []
    check_block(status, text)
    if status != 200:
        raise ValueError(f"HTTP {status}")
    m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', text, re.S)
    if not m:
        raise Blocked("no search data on page")
    props = json.loads(m.group(1)).get("props", {})
    st = props.get("initialState") or props.get("pageProps", {}).get("initialState")
    raw = st["search"]["items"]["listing"].get("items") or []
    rows = [r for r in (slim_row(it) for it in raw[:PAGE_SIZE]) if r]
    return len(raw), rows


def make_fetch(session=None):
    import requests
    s = session or requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Language": "ja,en;q=0.8", "Referer": "https://auctions.yahoo.co.jp/"})

    def fetch(term):
        r = s.get(SEARCH_URL, params={"p": term, "va": term, "b": 1, "n": PAGE_SIZE, "s1": "end", "o1": "a"}, timeout=HTTP_TIMEOUT)
        return r.status_code, r.text
    return fetch


def run(queries, rid, fetch=None, sleep=time.sleep, clock=time.monotonic, rng=random.uniform, dry_run=False):
    """-> the result dict. Never raises for a site problem; a block stops the batch."""
    now = dt.datetime.now(UTC)
    res = {"schema": SCHEMA, "request_id": rid, "run_at_utc": now.isoformat(timespec="seconds"), "dry_run": bool(dry_run), "status": "ok", "queries": []}
    if dry_run:
        res["status"] = "dry_run"
        res["queries"] = [{"q": q, "status": "dry_run", "rows": []} for q in queries]
        return res
    fetch = fetch or make_fetch()
    t0 = clock(); last = None; errors = 0; stop = ""
    for q in queries:
        item = {"q": q, "status": "", "rows": []}
        res["queries"].append(item)
        if stop:
            item["status"] = stop
            continue
        if last is not None:
            wait = last + GAP_S + rng(0.0, GAP_S * 0.5) - clock()
            if wait > 0:
                sleep(wait)
        if clock() - t0 > START_CUTOFF_S:
            stop = "skipped_deadline"; item["status"] = stop
            continue
        last = clock()
        try:
            status, text = fetch(q)
            raw_n, rows = parse_page(status, text)
        except Blocked as e:
            stop = "skipped_after_block"; item["status"] = "blocked"; item["error"] = str(e)[:80]; res["status"] = "blocked"
            continue
        except Exception as e:  # best-effort: one odd page must not stop the others (3 in a row do); only the class name is kept
            errors += 1; item["status"] = "error"; item["error"] = type(e).__name__
            if res["status"] == "ok":
                res["status"] = "partial"
            if errors >= MAX_CONSECUTIVE_ERRORS:
                stop = "skipped_after_errors"
            continue
        errors = 0
        item.update(status="ok", raw_n=raw_n, complete=raw_n < PAGE_SIZE, at_utc=dt.datetime.now(UTC).isoformat(timespec="seconds"), rows=rows)
    if res["status"] == "ok" and any(i["status"] != "ok" for i in res["queries"]):
        res["status"] = "partial"
    res["finished_utc"] = dt.datetime.now(UTC).isoformat(timespec="seconds")
    return res


def load_payload_token(env):
    """The ciphertext comes from the dispatch event file (never from an expanded expression, so it is not echoed in the log)."""
    path = env.get("GITHUB_EVENT_PATH")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            tok = ((json.load(f) or {}).get("inputs") or {}).get("payload")
        if tok:
            return tok
    return env.get("YC_PAYLOAD")


def main(env=None, out=OUT_NAME, fetch=None, sleep=time.sleep, get=api_get):
    env = os.environ if env is None else env
    logging.disable(logging.CRITICAL)
    try:
        key = env.get("YC_KEY")
        rid = clean_request_id(env.get("YC_REQUEST_ID"))
        data = decrypt_payload(load_payload_token(env), key)
        if not isinstance(data, dict) or data.get("request_id") != rid:
            raise Refused("payload does not belong to this request")
        queries = clean_queries(data.get("queries"), env.get("YC_N"))
        dry = str(env.get("YC_DRY_RUN", "")).lower() in ("1", "true", "yes")
        if not dry:
            repo, token = env.get("GITHUB_REPOSITORY"), env.get("GITHUB_TOKEN")
            if not repo or not token:
                raise Refused("no repository token, so the daily cap cannot be checked")
            used = queries_used_24h(repo, token, dt.datetime.now(UTC), env.get("GITHUB_RUN_ID"), get=get)
            print(f"caps: {used} queries in the last 24 h of {DAILY_QUERY_CAP}")
            if used + len(queries) > DAILY_QUERY_CAP:
                raise Refused(f"daily cap: {used} + {len(queries)} would pass {DAILY_QUERY_CAP}")
        res = run(queries, rid, fetch=fetch, sleep=sleep, dry_run=dry)
        blob = encrypt_result(res, key)
        with open(out, "wb") as f:
            f.write(blob)
        print(f"{res['status']}: {sum(1 for i in res['queries'] if i['status'] == 'ok')}/{len(queries)} ok")
        return 0
    except Refused as e:
        print(f"REFUSED: {e}")
        return 1
    except Exception as e:  # best-effort: nothing from a payload or page may reach the log, so only the exception class is printed
        print(f"FAILED: {type(e).__name__}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
