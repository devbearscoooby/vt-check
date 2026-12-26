#!/usr/bin/env python3
"""Unittests for vt-check. Fully mocked - never touches the network.

    python3 -m unittest discover -s tests -q
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
import unittest.mock

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import report as rpt  # noqa: E402
import vtclient  # noqa: E402
from vtclient import AuthError, Cache, NotFound, RateLimiter, VT, VTError, url_id  # noqa: E402


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------


def file_report(
    malicious=0,
    suspicious=0,
    undetected=60,
    hits=None,
    first_seen=1600000000,
    sha="a" * 64,
    names=None,
    size=1024,
    timeout=0,
    failure=0,
    type_unsupported=0,
    suspicious_hits=None,
):
    # VirusTotal hashes are 64 hex chars; pad short test values so they pass
    # the client-side hash validation.
    sha = (sha + "0" * 64)[:64]
    results = {}
    for engine, name in (hits or {}).items():
        results[engine] = {"category": "malicious", "result": name}
    for engine, name in (suspicious_hits or {}).items():
        results[engine] = {"category": "suspicious", "result": name}
    for i in range(undetected):
        results[f"clean{i}"] = {"category": "undetected", "result": None}
    for i in range(timeout):
        results[f"slow{i}"] = {"category": "timeout", "result": None}
    for i in range(failure):
        results[f"broken{i}"] = {"category": "failure", "result": None}
    for i in range(type_unsupported):
        results[f"unsupported{i}"] = {"category": "type-unsupported", "result": None}
    return {
        "data": {
            "id": sha,
            "type": "file",
            "attributes": {
                "sha256": sha,
                "meaningful_name": (names or ["setup.exe"])[0],
                "names": names or ["setup.exe"],
                "size": size,
                "type_description": "PE32 executable",
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": undetected,
                    "harmless": 0,
                    "timeout": timeout,
                    "failure": failure,
                    "type-unsupported": type_unsupported,
                },
                "last_analysis_results": results,
                "first_submission_date": first_seen,
                "last_analysis_date": first_seen + 86400,
                "tags": ["peexe", "installer"],
            },
        }
    }


def url_report(malicious=0, suspicious=0, undetected=60, url="https://example.com/x"):
    return {
        "data": {
            "id": url_id(url),
            "type": "url",
            "attributes": {
                "url": url,
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": undetected,
                    "harmless": 0,
                },
                "last_analysis_results": {
                    "Engine1": {"category": "malicious", "result": "phishing"}
                } if malicious else {},
                "categories": {"Engine1": "phishing"},
                "last_analysis_date": 1700000000,
            },
        }
    }


def domain_report(malicious=0, undetected=60, domain="example.com"):
    return {
        "data": {
            "id": domain,
            "type": "domain",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": 0,
                    "undetected": undetected,
                    "harmless": 0,
                },
                "last_analysis_results": {},
                "categories": {"X": "news"},
                "creation_date": 1400000000,
                "registrar": "Example Registrar",
                "reputation": 5,
            },
        }
    }


class FakeTransport:
    """Records calls, replays canned responses."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []
        self.counts = {}

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append({"method": method, "url": url, "headers": headers, "body": body})
        # longest needle wins, so "/files/<hash>" beats "/files"
        for needle in sorted(self.routes, key=len, reverse=True):
            if needle in url:
                response = self.routes[needle]
                # a list means "replay in order, stick on the last"
                if isinstance(response, list):
                    idx = min(self.counts.get(needle, 0), len(response) - 1)
                    self.counts[needle] = self.counts.get(needle, 0) + 1
                    response = response[idx]
                status, payload = response
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                return status, {}, raw
        return 404, {}, b'{"error": {"code": "NotFoundError"}}'


def make_client(transport, tmpdir, per_minute=0):
    return VT("testkey", cache_dir=tmpdir, per_minute=per_minute, transport=transport)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


class TestHelpers(unittest.TestCase):
    def test_url_id_matches_virustotal_scheme(self):
        # Known vector: VirusTotal strips base64 padding.
        self.assertEqual(url_id("https://example.com"), "aHR0cHM6Ly9leGFtcGxlLmNvbQ")

    def test_url_id_is_urlsafe(self):
        got = url_id("https://a.b/?q=1&x=~~")
        self.assertNotIn("+", got)
        self.assertNotIn("/", got)
        self.assertNotIn("=", got)

    def test_sha256_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"hello")
            path = fh.name
        try:
            self.assertEqual(
                vtclient.sha256_file(path),
                "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            )
        finally:
            os.unlink(path)

    def test_load_api_key_precedence(self):
        self.assertEqual(vtclient.load_api_key("explicit"), "explicit")
        os.environ["VT_API_KEY"] = "fromenv"
        try:
            self.assertEqual(vtclient.load_api_key(None), "fromenv")
        finally:
            del os.environ["VT_API_KEY"]

    def test_empty_key_raises(self):
        with self.assertRaises(AuthError):
            VT("")

    def _keyfile(self, text):
        """Point the loader at a temp HOME so real config is never touched."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = pathlib.Path(tmp.name) / ".config" / "vt-check"
        cfg.mkdir(parents=True)
        (cfg / "api_key").write_text(text)
        patcher = unittest.mock.patch.dict(os.environ, {"HOME": tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("VT_API_KEY", None)
        return tmp.name

    def test_keyfile_skips_comment_header(self):
        self._keyfile("# a comment\n# another\n\nabcdef1234567890\n")
        self.assertEqual(vtclient.load_api_key(None), "abcdef1234567890")

    def test_keyfile_placeholder_is_ignored(self):
        self._keyfile("# header\nPASTE_YOUR_KEY_HERE\n")
        self.assertEqual(vtclient.load_api_key(None), "")

    def test_keyfile_plain(self):
        self._keyfile("deadbeef\n")
        self.assertEqual(vtclient.load_api_key(None), "deadbeef")

    def test_keyfile_missing_returns_empty(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patcher = unittest.mock.patch.dict(os.environ, {"HOME": tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("VT_API_KEY", None)
        self.assertEqual(vtclient.load_api_key(None), "")


class TestRateLimiter(unittest.TestCase):
    def test_allows_up_to_limit_then_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            rl = RateLimiter(pathlib.Path(tmp) / "rl.json", per_minute=2, window=60)
            rl.acquire()
            rl.acquire()
            with self.assertRaises(VTError):
                rl.acquire(wait=False)

    def test_persists_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "rl.json"
            RateLimiter(path, per_minute=1, window=60).acquire()
            with self.assertRaises(VTError):
                RateLimiter(path, per_minute=1, window=60).acquire(wait=False)

    def test_zero_means_unlimited(self):
        with tempfile.TemporaryDirectory() as tmp:
            rl = RateLimiter(pathlib.Path(tmp) / "rl.json", per_minute=0)
            for _ in range(20):
                rl.acquire(wait=False)


class TestCache(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Cache(tmp, ttl=60)
            c.put("k1", {"a": 1})
            self.assertEqual(c.get("k1"), {"a": 1})

    def test_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Cache(tmp, ttl=0.0001)
            c.put("k1", {"a": 1})
            import time
            time.sleep(0.01)
            self.assertIsNone(c.get("k1"))

    def test_missing_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(Cache(tmp).get("nope"))


# --------------------------------------------------------------------------
# client
# --------------------------------------------------------------------------


H = "a" * 64


class TestClient(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_sends_api_key_header(self):
        t = FakeTransport({f"/files/{H}": (200, file_report(sha=H))})
        c = make_client(t, self.tmp.name)
        c.file_report(H)
        self.assertEqual(t.calls[0]["headers"]["x-apikey"], "testkey")

    def test_get_is_cached(self):
        t = FakeTransport({f"/files/{H}": (200, file_report(sha=H))})
        c = make_client(t, self.tmp.name)
        c.file_report(H)
        c.file_report(H)
        self.assertEqual(len(t.calls), 1)

    def test_refresh_bypasses_cache(self):
        t = FakeTransport({f"/files/{H}": (200, file_report(sha=H))})
        c = make_client(t, self.tmp.name)
        c.file_report(H)
        c.file_report(H, refresh=True)
        self.assertEqual(len(t.calls), 2)

    def test_404_raises_notfound(self):
        t = FakeTransport({})
        c = make_client(t, self.tmp.name)
        with self.assertRaises(NotFound):
            c.file_report("0" * 64)

    def test_401_raises_autherror(self):
        t = FakeTransport({"/files/": (401, {"error": "bad key"})})
        c = make_client(t, self.tmp.name)
        with self.assertRaises(AuthError):
            c.file_report(H)

    def test_429_retries_then_fails(self):
        t = FakeTransport({"/files/": (429, {"error": "quota"})})
        c = make_client(t, self.tmp.name)
        c.retries = 0
        with self.assertRaises(VTError) as ctx:
            c.file_report(H)
        self.assertIn("quota", str(ctx.exception))

    def test_500_retries_then_fails(self):
        t = FakeTransport({"/files/": (500, {"error": "boom"})})
        c = make_client(t, self.tmp.name)
        c.retries = 0
        with self.assertRaises(VTError):
            c.file_report(H)

    def test_url_report_uses_base64_id(self):
        url = "https://example.com/x"
        t = FakeTransport({"/urls/": (200, url_report(url=url))})
        c = make_client(t, self.tmp.name)
        c.url_report(url)
        self.assertIn(url_id(url), t.calls[0]["url"])

    def test_upload_rejects_oversize(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"x" * 100)
            path = fh.name
        try:
            c = make_client(FakeTransport(), self.tmp.name)
            original = vtclient.FREE_UPLOAD_LIMIT
            vtclient.FREE_UPLOAD_LIMIT = 10
            try:
                with self.assertRaises(VTError):
                    c.upload_file(path)
            finally:
                vtclient.FREE_UPLOAD_LIMIT = original
        finally:
            os.unlink(path)

    def test_upload_builds_multipart(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as fh:
            fh.write(b"MZ payload")
            path = fh.name
        try:
            t = FakeTransport({"/files": (200, {"data": {"id": "analysis-1"}})})
            c = make_client(t, self.tmp.name)
            c.upload_file(path)
            call = t.calls[0]
            self.assertEqual(call["method"], "POST")
            self.assertIn(b"MZ payload", call["body"])
            self.assertIn(b'filename="' + os.path.basename(path).encode(), call["body"])
        finally:
            os.unlink(path)

    def test_scan_url_posts_form(self):
        t = FakeTransport({"/urls": (200, {"data": {"id": "a1"}})})
        c = make_client(t, self.tmp.name)
        c.scan_url("https://e.com")
        self.assertEqual(t.calls[0]["method"], "POST")
        self.assertEqual(t.calls[0]["body"], b"url=https%3A%2F%2Fe.com")

    def test_wait_analysis_polls_until_completed(self):
        responses = iter([
            {"data": {"attributes": {"status": "queued"}}},
            {"data": {"attributes": {"status": "completed"}}},
        ])

        class PollingTransport:
            def __init__(self):
                self.n = 0

            def __call__(self, *a, **kw):
                self.n += 1
                return 200, {}, json.dumps(next(responses)).encode()

        c = make_client(PollingTransport(), self.tmp.name)
        out = c.wait_analysis("a1", timeout=5, interval=0)
        self.assertEqual(out["data"]["attributes"]["status"], "completed")

    def test_analysis_is_not_cached(self):
        t = FakeTransport({"/analyses/": (200, {"data": {"attributes": {"status": "queued"}}})})
        c = make_client(t, self.tmp.name)
        c.analysis("a1")
        c.analysis("a1")
        self.assertEqual(len(t.calls), 2)


# --------------------------------------------------------------------------
# verdict logic - the part that actually matters
# --------------------------------------------------------------------------


class TestVerdicts(unittest.TestCase):
    def test_clean_file(self):
        s = rpt.summarise_file(file_report(malicious=0, undetected=70))
        self.assertEqual(s["verdict"], "clean")
        self.assertEqual(s["stats"]["total"], 70)

    def test_no_engines_is_unknown(self):
        s = rpt.summarise_file(file_report(malicious=0, undetected=0))
        self.assertEqual(s["verdict"], "unknown")

    def test_heavy_agreement_is_malicious(self):
        hits = {f"Engine{i}": f"Trojan:Win32/Wacatac.B!ml" for i in range(12)}
        s = rpt.summarise_file(file_report(malicious=12, undetected=58, hits=hits))
        self.assertEqual(s["verdict"], "malicious")

    def test_single_noisy_engine_is_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Bkav": "W32.AIDetectMalware"})
        )
        self.assertEqual(s["verdict"], "grey")
        self.assertTrue(any("low-signal" in r for r in s["reasons"]))

    def test_single_credible_engine_is_suspicious(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Kaspersky": "Trojan.Win32.Foo"})
        )
        self.assertEqual(s["verdict"], "suspicious")

    def test_two_credible_engines_malicious(self):
        s = rpt.summarise_file(
            file_report(
                malicious=2,
                undetected=68,
                hits={"Kaspersky": "Trojan.Win32.Foo", "ESET-NOD32": "Win32/Foo"},
            )
        )
        self.assertEqual(s["verdict"], "malicious")

    def test_riskware_single_hit_is_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Kaspersky": "not-a-virus:Riskware.Crack"})
        )
        self.assertEqual(s["verdict"], "grey")

    def test_engine_agreement_is_reported(self):
        hits = {"A": "Trojan:Win32/Wacatac.B!ml", "B": "Trojan.Win32.Wacatac", "C": "Wacatac"}
        s = rpt.summarise_file(file_report(malicious=3, undetected=67, hits=hits))
        self.assertTrue(any("agree on family" in r for r in s["reasons"]))

    def test_fresh_sample_is_flagged_in_reasons(self):
        import time
        now = int(time.time())
        s = rpt.summarise_file(file_report(first_seen=now - 3600))
        self.assertTrue(any("new sample" in r for r in s["reasons"]))

    def test_detections_are_engine_name_pairs(self):
        s = rpt.summarise_file(file_report(malicious=1, undetected=69, hits={"Bkav": "X"}))
        self.assertEqual(s["detections"], [("Bkav", "X")])

    def test_url_clean(self):
        self.assertEqual(rpt.summarise_url(url_report(0))["verdict"], "clean")

    def test_url_malicious_needs_three(self):
        self.assertEqual(rpt.summarise_url(url_report(2))["verdict"], "suspicious")
        self.assertEqual(rpt.summarise_url(url_report(3))["verdict"], "malicious")

    def test_domain_clean(self):
        self.assertEqual(rpt.summarise_domain(domain_report(0))["verdict"], "clean")

    def test_domain_malicious(self):
        self.assertEqual(rpt.summarise_domain(domain_report(5))["verdict"], "malicious")

    def test_ip_summary(self):
        payload = {
            "data": {
                "id": "1.2.3.4",
                "attributes": {
                    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 80},
                    "last_analysis_results": {},
                    "as_owner": "Example ASN",
                    "asn": 1234,
                    "country": "DZ",
                },
            }
        }
        s = rpt.summarise_ip(payload)
        self.assertEqual(s["verdict"], "clean")
        self.assertTrue(any("Example ASN" in r for r in s["reasons"]))


class TestClassify(unittest.TestCase):
    def test_classify_kinds(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("vtcheck_cli", HERE / "vt-check.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        self.assertEqual(mod.classify("https://example.com/a.zip")[0], "url")
        self.assertEqual(mod.classify("example.com")[0], "domain")
        self.assertEqual(mod.classify("1.2.3.4")[0], "ip")
        self.assertEqual(mod.classify("::1")[0], "ip")
        self.assertEqual(mod.classify("not a thing")[0], "unknown")

        with tempfile.NamedTemporaryFile(suffix=".bin") as fh:
            self.assertEqual(mod.classify(fh.name)[0], "file")

    def test_version_flag_exits_zero(self):
        import contextlib
        import io
        import importlib.util

        spec = importlib.util.spec_from_file_location("vtcheck_cli_version", HERE / "vt-check.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as exc:
                mod.main(["--version"], client=object())
        self.assertEqual(exc.exception.code, 0)
        self.assertIn("vt-check", out.getvalue())


# --------------------------------------------------------------------------
# end to end (mocked transport, real CLI plumbing)
# --------------------------------------------------------------------------


class TestEndToEnd(unittest.TestCase):
    def setUp(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("vtcheck_cli", HERE / "vt-check.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        # snapshot the key loader once; tests restore it in tearDown
        self._real_loader = self.mod.vtclient.load_api_key
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(setattr, self.mod.vtclient, "load_api_key", self._real_loader)

    def _run(self, routes, argv):
        import contextlib
        import io

        t = FakeTransport(routes)
        client = make_client(t, self.tmp.name)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.mod.main(argv, client=client)
        self.transport = t
        return code, out.getvalue(), err.getvalue()

    def test_clean_domain_exits_zero(self):
        code, out, _ = self._run({"/domains/": (200, domain_report(0))}, ["example.com"])
        self.assertEqual(code, 0)
        self.assertIn("CLEAN", out)

    def test_malicious_exits_two(self):
        code, out, _ = self._run({"/domains/": (200, domain_report(9))}, ["example.com"])
        self.assertEqual(code, 2)
        self.assertIn("MALICIOUS", out)

    def test_unknown_file_without_upload_is_not_uploaded(self):
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
            fh.write(b"MZ")
            path = fh.name
        try:
            code, out, _ = self._run({}, [path])
            self.assertEqual(code, 0)
            self.assertIn("UNKNOWN", out)
            self.assertIn("--upload", out)
        finally:
            os.unlink(path)

    def test_unknown_file_with_upload_submits(self):
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
            fh.write(b"MZ payload")
            path = fh.name
        try:
            digest = vtclient.sha256_file(path)
            code, _out, _err = self._run(
                {
                    # first lookup misses, so the client must upload, then re-fetch
                    f"/files/{digest}": [
                        (404, {"error": {"code": "NotFoundError"}}),
                        (200, file_report(malicious=0, sha=digest)),
                    ],
                    "/files": (200, {"data": {"id": "an1"}}),
                    "/analyses/an1": (200, {"data": {"attributes": {"status": "completed"}}}),
                },
                ["--upload", path],
            )
            self.assertEqual(code, 0)
            methods = [c["method"] for c in self.transport.calls]
            self.assertIn("POST", methods)
        finally:
            os.unlink(path)

    def test_quiet_one_line(self):
        code, out, _ = self._run({"/domains/": (200, domain_report(0))}, ["--quiet", "example.com"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 1)

    def test_json_output_parses(self):
        code, out, _ = self._run({"/domains/": (200, domain_report(0))}, ["--json", "example.com"])
        payload = json.loads(out)
        self.assertEqual(payload[0]["verdict"], "clean")

    def test_csv_written(self):
        target = pathlib.Path(self.tmp.name) / "out.csv"
        self._run({"/domains/": (200, domain_report(0))}, ["--csv", str(target), "example.com"])
        text = target.read_text()
        self.assertIn("verdict", text)
        self.assertIn("clean", text)

    def test_bulk_from_list_file(self):
        listing = pathlib.Path(self.tmp.name) / "urls.txt"
        listing.write_text("# comment\nexample.com\n\nhttps://other.com\n")
        code, out, _ = self._run(
            {"/domains/": (200, domain_report(0)), "/urls/": (200, url_report(0))},
            ["--quiet", "-f", str(listing)],
        )
        self.assertEqual(len(out.strip().splitlines()), 2)

    def test_missing_key_exits_three(self):
        self.mod.vtclient.load_api_key = lambda explicit=None: ""
        import contextlib
        import io

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.mod.main(["example.com"])
        self.assertEqual(code, 3)
        self.assertIn("no API key", err.getvalue())

    def test_no_targets_prints_help(self):
        import contextlib
        import io

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.mod.main([])
        self.assertEqual(code, 3)
        self.assertIn("usage", out.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
