"""Tests for count.py. No network, fake pages, throw-away key. Uses only made-up terms."""
import contextlib, datetime as dt, io, json, os, re, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, ROOT)
import count as C
from cryptography.fernet import Fernet

KEY = Fernet.generate_key().decode()
TERMS = ["zzterm alpha beta", "zzterm gamma"]
UTC = dt.timezone.utc


def page(items):
    nd = {"props": {"initialState": {"search": {"items": {"listing": {"items": items}}}}}}
    return 200, '<html><script id="__NEXT_DATA__" type="application/json">' + json.dumps(nd) + "</script></html>"


def item(i, title="zzlisting title", price=100):
    return {"auctionId": f"x{i}", "title": title, "price": price, "buyNowPrice": None, "endTime": "2026-12-09T12:00:00+09:00", "isFleamarketItem": False}


def payload(rid="od-1", queries=TERMS, key=KEY):
    return Fernet(key.encode()).encrypt(json.dumps({"v": 1, "request_id": rid, "queries": queries}, ensure_ascii=False).encode()).decode()


def env(rid="od-1", n=None, dry="false", key=KEY, tok=None, **kw):
    e = {"YC_KEY": key, "YC_REQUEST_ID": rid, "YC_N": str(len(TERMS) if n is None else n), "YC_DRY_RUN": dry, "YC_PAYLOAD": tok if tok is not None else payload(rid),
         "GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_RUN_ID": "5"}
    e.update(kw)
    return e


def quiet(**kw):
    """Run main with captured output; -> (rc, stdout+stderr, result dict or None)."""
    d = tempfile.mkdtemp(); out = os.path.join(d, "result.bin"); buf = io.StringIO()
    kw.setdefault("get", lambda p, t: {"workflow_runs": []}); kw.setdefault("sleep", lambda s: None)
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = C.main(out=out, **kw)
    res = None
    if os.path.exists(out):
        res = json.loads(Fernet(KEY.encode()).decrypt(open(out, "rb").read()).decode())
    return rc, buf.getvalue(), res


class Crypto(unittest.TestCase):
    def test_roundtrip_and_wrong_key(self):
        self.assertEqual(C.decrypt_payload(payload(), KEY)["queries"], TERMS)
        with self.assertRaises(C.Refused): C.decrypt_payload(payload(), Fernet.generate_key().decode())
        with self.assertRaises(C.Refused): C.decrypt_payload(payload()[:-4] + "AAAA", KEY)
        with self.assertRaises(C.Refused): C.decrypt_payload(payload(), "")
        with self.assertRaises(C.Refused): C.decrypt_payload(payload(), "not-a-key")

    def test_result_is_ciphertext_only(self):
        blob = C.encrypt_result({"q": TERMS[0]}, KEY)
        self.assertNotIn(b"zzterm", blob)


class Checks(unittest.TestCase):
    def test_queries_and_ids(self):
        self.assertEqual(C.clean_queries(["a  b", "a b", "c"], 2), ["a b", "c"])
        for bad in ([], "x", [1], [""], ["x" * 201], [str(i) for i in range(11)]):
            with self.assertRaises(C.Refused): C.clean_queries(bad)
        with self.assertRaises(C.Refused): C.clean_queries(["a", "b"], 3)
        with self.assertRaises(C.Refused): C.clean_request_id("a b")
        with self.assertRaises(C.Refused): C.clean_request_id("x" * 49)
        self.assertEqual(C.clean_request_id("od-20261208-161800"), "od-20261208-161800")


class Pages(unittest.TestCase):
    def test_parse(self):
        n, rows = C.parse_page(*page([item(1), item(2)])); self.assertEqual(n, 2); self.assertEqual(rows[0]["id"], "x1"); self.assertEqual(rows[0]["e"], "2026-12-09T03:00:00+00:00")
        self.assertEqual(C.parse_page(404, ""), (0, []))
        n, rows = C.parse_page(*page([item(i) for i in range(50)])); self.assertEqual(n, 50)
    def test_blocks(self):
        for st in C.BLOCK_STATUSES:
            with self.assertRaises(C.Blocked): C.parse_page(st, "")
        with self.assertRaises(C.Blocked): C.parse_page(200, "<title>Just a moment...</title>")
        with self.assertRaises(C.Blocked): C.parse_page(200, "<html>captcha</html>")
        with self.assertRaises(C.Blocked): C.parse_page(200, "<html>nothing here</html>")
        with self.assertRaises(ValueError): C.parse_page(500, "x")


class Run(unittest.TestCase):
    def test_end_to_end_result_and_flags(self):
        calls = []
        def fetch(q): calls.append(q); return page([item(1)]) if q == TERMS[0] else page([item(i) for i in range(50)])
        rc, out, res = quiet(env=env(), fetch=fetch)
        self.assertEqual(rc, 0); self.assertEqual(calls, TERMS)
        self.assertEqual(res["request_id"], "od-1"); self.assertEqual(res["status"], "ok")
        a, b = res["queries"]; self.assertEqual((a["q"], a["complete"], a["raw_n"]), (TERMS[0], True, 1)); self.assertFalse(b["complete"])
    def test_log_never_shows_terms_titles_key_or_ciphertext(self):
        tok = payload()
        def fetch(q): return page([item(1, title="zzlisting secret title")])
        rc, out, res = quiet(env=env(tok=tok), fetch=fetch)
        for bad in ("zzterm", "zzlisting", KEY, tok[:20]): self.assertNotIn(bad, out)
        self.assertIn("2/2 ok", out)
    def test_exception_text_with_the_term_never_reaches_the_log_or_output_file(self):
        def fetch(q): raise ConnectionError(f"failed for https://x/search?p={q}")
        rc, out, res = quiet(env=env(), fetch=fetch)
        self.assertEqual(rc, 0); self.assertNotIn("zzterm", out); self.assertEqual(res["queries"][0]["error"], "ConnectionError"); self.assertEqual(res["status"], "partial")
        self.assertEqual(res["queries"][0]["status"], "error"); self.assertEqual(res["queries"][1]["status"], "error")
    def test_unexpected_crash_prints_class_name_only(self):
        orig = C.run
        def boom(*a, **k): raise KeyError("zzterm alpha beta")
        C.run = boom
        try: rc, out, res = quiet(env=env(), fetch=lambda q: page([]))
        finally: C.run = orig
        self.assertEqual(rc, 1); self.assertNotIn("zzterm", out); self.assertIn("FAILED: KeyError", out)
    def test_block_stops_the_batch_at_once(self):
        calls = []
        def fetch(q): calls.append(q); return 403, ""
        rc, out, res = quiet(env=env(), fetch=fetch)
        self.assertEqual(rc, 0); self.assertEqual(len(calls), 1); self.assertEqual(res["status"], "blocked"); self.assertEqual([i["status"] for i in res["queries"]], ["blocked", "skipped_after_block"])
    def test_three_errors_in_a_row_stop(self):
        qs = [f"zzterm {i}" for i in range(5)]; calls = []
        def fetch(q): calls.append(q); raise TimeoutError("x")
        rc, out, res = quiet(env=env(n=5, tok=payload(queries=qs)), fetch=fetch)
        self.assertEqual(len(calls), 3); self.assertEqual(res["queries"][3]["status"], "skipped_after_errors")
    def test_pacing_gap_between_requests(self):
        waits = []; t = [0.0]
        def sleep(s): waits.append(s); t[0] += s
        res = C.run(TERMS, "r", fetch=lambda q: page([]), sleep=sleep, clock=lambda: t[0], rng=lambda a, b: 0.0)
        self.assertEqual(len(waits), 1); self.assertAlmostEqual(waits[0], 1.5)
    def test_deadline_skips_the_rest(self):
        t = [0.0]
        def clock(): t[0] += 100.0; return t[0]
        res = C.run(["a", "b", "c", "d"], "r", fetch=lambda q: page([]), sleep=lambda s: None, clock=clock)
        self.assertIn("skipped_deadline", [i["status"] for i in res["queries"]])

class Refusals(unittest.TestCase):
    def test_wrong_key_wrong_request_wrong_n_no_payload(self):
        for e in (env(key=Fernet.generate_key().decode()), env(rid="od-2", tok=payload("od-1")), env(n=3), env(tok="")):
            rc, out, res = quiet(env=e, fetch=lambda q: self.fail("no request may be made")); self.assertEqual(rc, 1); self.assertIsNone(res); self.assertIn("REFUSED", out)
    def test_payload_comes_from_the_event_file(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "event.json"); json.dump({"inputs": {"payload": payload()}}, open(p, "w"))
        e = env(tok=""); e["GITHUB_EVENT_PATH"] = p
        rc, out, res = quiet(env=e, fetch=lambda q: page([item(1)])); self.assertEqual(rc, 0)
    def test_daily_cap(self):
        def runs(n_each, count): return {"workflow_runs": [{"id": 100 + i, "display_title": f"batch od-{i} q={n_each}", "conclusion": "success"} for i in range(count)]}
        rc, out, res = quiet(env=env(), fetch=lambda q: self.fail("cap"), get=lambda p, t: runs(10, 30)); self.assertEqual(rc, 1); self.assertIn("daily cap", out)        # 300 used + 2
        rc, out, res = quiet(env=env(), fetch=lambda q: page([]), get=lambda p, t: runs(10, 29)); self.assertEqual(rc, 0)                                                   # 290 + 2 = 292
        r = runs(10, 30); r["workflow_runs"][0]["conclusion"] = "failure"; r["workflow_runs"][1]["conclusion"] = "cancelled"
        rc, out, res = quiet(env=env(), fetch=lambda q: page([]), get=lambda p, t: r); self.assertEqual(rc, 0)                                                              # failed / cancelled runs searched nothing
        r = runs(10, 30); r["workflow_runs"][0]["id"] = 5
        self.assertEqual(C.queries_used_24h("o/r", "t", dt.datetime.now(UTC), "5", get=lambda p, t: r), 290)                                                              # this run itself is not counted
    def test_cap_reads_every_page_and_fails_closed(self):
        full = {"workflow_runs": [{"id": i, "display_title": "batch x q=1", "conclusion": "success"} for i in range(100)]}
        self.assertEqual(C.queries_used_24h("o/r", "t", dt.datetime.now(UTC), get=lambda p, t: full if "&page=1" in p else {"workflow_runs": [full["workflow_runs"][0]]}), 101)
        with self.assertRaises(C.Refused): C.queries_used_24h("o/r", "t", dt.datetime.now(UTC), get=lambda p, t: full, max_pages=3)
        seen = []
        C.queries_used_24h("o/r", "t", dt.datetime.now(UTC), get=lambda p, t: seen.append(p) or {"workflow_runs": []}); self.assertIn("/workflows/yahoo-count.yml/runs", seen[0])
    def test_dry_run_makes_no_request_and_no_cap_check(self):
        rc, out, res = quiet(env=env(dry="true"), fetch=lambda q: self.fail("no request"), get=lambda p, t: self.fail("no api"))
        self.assertEqual(rc, 0); self.assertEqual(res["status"], "dry_run"); self.assertTrue(res["dry_run"]); self.assertNotIn("zzterm", out)


class Repo(unittest.TestCase):
    def files(self):
        for base, dirs, fs in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "tests")]
            for f in fs: yield os.path.join(base, f)
    def test_workflow_hygiene(self):
        wf = open(os.path.join(ROOT, ".github", "workflows", "yahoo-count.yml"), encoding="utf-8").read()
        self.assertIn("retention-days: 1", wf); self.assertNotIn("inputs.payload", wf); self.assertNotIn("inputs.queries", wf); self.assertNotIn("pull_request", wf)
        self.assertIn("name: \"result-${{ inputs.request_id }}\"", wf); self.assertIn("secrets.YC_KEY", wf); self.assertNotIn("schedule", wf); self.assertIn("actions: read", wf)
        self.assertNotIn("echo", wf); self.assertNotIn("set -x", wf)
    def test_no_company_or_hunt_words_anywhere_in_the_repo(self):
        banned = [w[::-1] for w in ("hctawthgin", "ctc", "eluspac", "tobgge", "esiwmas", "hsram", "iracrem", "retrahc", "kcaj")]   # reversed on purpose
        for p in self.files():
            low = open(p, encoding="utf-8", errors="ignore").read().lower()
            for w in banned: self.assertNotIn(w, low, f"{w} in {p}")
    def test_prints_are_an_exact_allow_list(self):
        src = open(os.path.join(ROOT, "count.py"), encoding="utf-8").read()
        allowed = {"used", "DAILY_QUERY_CAP", "e", "type(e).__name__", "res['status']", "sum(1 for i in res['queries'] if i['status'] == 'ok')", "len(queries)", "used + len(queries)"}
        found = set()
        for m in re.finditer(r"print\((.*)\)", src):
            found |= set(re.findall(r"\{([^}]*)\}", m.group(1)))
        self.assertTrue(found <= allowed, found - allowed)
        self.assertEqual(len(re.findall(r"print\(", src)), 4)       # and there are only these four print calls


if __name__ == "__main__":
    unittest.main()
