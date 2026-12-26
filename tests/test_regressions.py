#!/usr/bin/env python3
"""Regression tests for the audit fixes. Fully mocked - no network.

    python3 -m unittest discover -s tests -q
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import report as rpt  # noqa: E402
import vtclient  # noqa: E402
from vtclient import AuthError, Cache, RateLimiter, VT, VTError  # noqa: E402
from test_vtcheck import (  # noqa: E402
    FakeTransport,
    domain_report,
    file_report,
    make_client,
    url_report,
)


def report_with_stats(
    stats,
    mal_hits=None,
    sus_hits=None,
    first_seen=1600000000,
    sha="b" * 64,
):
    """Build a file report from an explicit statistics dict."""
    results = {}
    for engine, name in (mal_hits or {}).items():
        results[engine] = {"category": "malicious", "result": name}
    for engine, name in (sus_hits or {}).items():
        results[engine] = {"category": "suspicious", "result": name}
    for i in range(stats.get("undetected", 0)):
        results[f"clean{i}"] = {"category": "undetected", "result": None}
    for i in range(stats.get("timeout", 0)):
        results[f"slow{i}"] = {"category": "timeout", "result": None}
    for i in range(stats.get("failure", 0)):
        results[f"broken{i}"] = {"category": "failure", "result": None}
    for i in range(stats.get("type-unsupported", 0)):
        results[f"unsup{i}"] = {"category": "type-unsupported", "result": None}
    return {
        "data": {
            "id": sha,
            "type": "file",
            "attributes": {
                "sha256": sha,
                "names": ["sample.exe"],
                "size": 2048,
                "last_analysis_stats": stats,
                "last_analysis_results": results,
                "first_submission_date": first_seen,
            },
        }
    }


# --------------------------------------------------------------------------
# 2.1 detection truncation
# --------------------------------------------------------------------------


class TestDetectionTruncation(unittest.TestCase):
    def test_classification_sees_more_than_eight_detections(self):
        # Nine credible engines agree on one family; only the 9th pushes the
        # count past the old display limit. If _names() truncated to 8 the
        # ninth would be lost from classification.
        hits = {f"Engine{i:02d}": "Trojan.Win32.Wacatac" for i in range(9)}
        s = rpt.summarise_file(file_report(malicious=9, undetected=61, hits=hits))
        self.assertEqual(s["verdict"], "malicious")
        self.assertEqual(len(s["detections"]), 9)

    def test_consensus_detected_beyond_display_limit(self):
        # The agreeing pair sits at positions 9 and 10 alphabetically.
        hits = {f"A{i:02d}": "Trojan.Win32.Generic" for i in range(8)}
        hits["Z09"] = "Trojan.Win32.Zbot"
        hits["Z10"] = "Win32/Zbot.A"
        s = rpt.summarise_file(file_report(malicious=10, undetected=60, hits=hits))
        self.assertTrue(
            any("zbot" in r.lower() for r in s["reasons"]),
            s["reasons"],
        )

    def test_all_detections_are_returned_not_truncated(self):
        hits = {f"Engine{i:02d}": "Trojan.Win32.Foo" for i in range(25)}
        s = rpt.summarise_file(file_report(malicious=25, undetected=45, hits=hits))
        self.assertEqual(len(s["detections"]), 25)

    def test_display_limit_is_separate_constant(self):
        self.assertGreaterEqual(rpt.DETECTION_DISPLAY_LIMIT, 1)


# --------------------------------------------------------------------------
# 2.2 family normalisation
# --------------------------------------------------------------------------


class TestFamilyNormalisation(unittest.TestCase):
    def test_wacatac_with_ml_suffix(self):
        self.assertEqual(rpt._family_key("Trojan:Win32/Wacatac.B!ml"), "wacatac")

    def test_wacatac_variants_agree(self):
        variants = [
            "Trojan:Win32/Wacatac.B!ml",
            "Trojan.Win32.Wacatac",
            "Wacatac",
            "Win32/Wacatac.A",
            "Trojan/Win32.Wacatac!MTB",
        ]
        keys = {rpt._family_key(v) for v in variants}
        self.assertEqual(keys, {"wacatac"})

    def test_platform_tokens_stripped(self):
        self.assertEqual(rpt._family_key("Trojan.Win64.Zbot"), "zbot")
        self.assertEqual(rpt._family_key("ELF.Trojan.Linux.Mirai"), "mirai")
        self.assertEqual(rpt._family_key("Trojan.Android.Banker"), "banker")

    def test_generic_labels_have_no_family(self):
        for label in (
            "HEUR:Trojan.Win32.Generic",
            "Trojan.GenericKD.12345",
            "Malware.AI.391827364",
            "Trojan.Win32.Agent.gen",
            "W32/Agent.A!tr",
            "Trojan.Script.Agent",
            "Gen:Heur.Mint.Zard",
        ):
            self.assertEqual(rpt._family_key(label), "", label)

    def test_single_letter_variant_not_used_as_family(self):
        # The old implementation returned "b" here.
        self.assertNotEqual(rpt._family_key("Trojan:Win32/Wacatac.B!ml"), "b")

    def test_not_a_virus_prefix_does_not_become_family(self):
        self.assertNotEqual(rpt._family_key("not-a-virus:Riskware.RemoteAdmin"), "not")
        self.assertEqual(rpt._family_key("not-a-virus:Riskware.RemoteAdmin"), "")

    def test_unrelated_families_differ(self):
        self.assertNotEqual(
            rpt._family_key("Trojan.Win32.Wacatac"),
            rpt._family_key("Trojan.Win32.Zbot"),
        )

    def test_non_string_input_is_safe(self):
        for value in (None, 123, [], {}, True):
            self.assertEqual(rpt._family_key(value), "")

    def test_numeric_only_label_has_no_family(self):
        self.assertEqual(rpt._family_key("12345"), "")


# --------------------------------------------------------------------------
# 2.7 family consensus
# --------------------------------------------------------------------------


class TestFamilyConsensus(unittest.TestCase):
    def test_two_generic_labels_do_not_agree(self):
        hits = {
            "Kaspersky": "HEUR:Trojan.Win32.Generic",
            "ESET-NOD32": "Trojan.Win32.Generic",
        }
        s = rpt.summarise_file(file_report(malicious=2, undetected=68, hits=hits))
        self.assertFalse(any("agree on family" in r for r in s["reasons"]))

    def test_two_named_families_agree(self):
        hits = {"Kaspersky": "Trojan.Win32.Zbot", "ESET-NOD32": "Win32/Zbot.A"}
        s = rpt.summarise_file(file_report(malicious=2, undetected=68, hits=hits))
        self.assertTrue(any("agree on family zbot" in r for r in s["reasons"]))

    def test_noisy_engine_does_not_create_consensus(self):
        hits = {"Bkav": "Trojan.Win32.Zbot", "Kaspersky": "Trojan.Win32.Zbot"}
        s = rpt.summarise_file(file_report(malicious=2, undetected=68, hits=hits))
        self.assertFalse(any("agree on family" in r for r in s["reasons"]))

    def test_consensus_needs_two_engines(self):
        hits = {"Kaspersky": "Trojan.Win32.Zbot"}
        s = rpt.summarise_file(file_report(malicious=1, undetected=69, hits=hits))
        self.assertFalse(any("agree on family" in r for r in s["reasons"]))


# --------------------------------------------------------------------------
# 2.3 timeout / failure handling
# --------------------------------------------------------------------------


class TestIncompleteAnalysis(unittest.TestCase):
    def test_all_engines_timing_out_is_unknown_not_clean(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0,
                 "timeout": 70}
            )
        )
        self.assertEqual(s["verdict"], "unknown")

    def test_all_engines_failing_is_unknown(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0,
                 "failure": 70}
            )
        )
        self.assertEqual(s["verdict"], "unknown")

    def test_type_unsupported_is_unknown(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0,
                 "type-unsupported": 70}
            )
        )
        self.assertEqual(s["verdict"], "unknown")

    def test_timeouts_excluded_from_denominator(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 0,
                 "timeout": 10}
            )
        )
        self.assertEqual(s["stats"]["completed"], 60)
        self.assertEqual(s["stats"]["incomplete"], 10)
        self.assertEqual(s["stats"]["total"], 70)
        self.assertIn("60", " ".join(s["reasons"]))

    def test_mixed_completed_and_failed(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 1, "suspicious": 0, "undetected": 59, "harmless": 0,
                 "failure": 5, "timeout": 5},
                mal_hits={"Kaspersky": "Trojan.Win32.Zbot"},
            )
        )
        self.assertEqual(s["stats"]["completed"], 60)
        self.assertTrue(any("no result" in r for r in s["reasons"]))

    def test_too_few_completed_is_unknown_not_clean(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 0, "undetected": 2, "harmless": 0}
            )
        )
        self.assertEqual(s["verdict"], "unknown")

    def test_clean_requires_minimum_completed(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 0, "undetected": 70, "harmless": 0}
            )
        )
        self.assertEqual(s["verdict"], "clean")


# --------------------------------------------------------------------------
# 2.4 grey families
# --------------------------------------------------------------------------


class TestGreyClassification(unittest.TestCase):
    def test_generic_malware_is_not_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Kaspersky": "Trojan.Win32.Generic"})
        )
        self.assertNotEqual(s["verdict"], "grey")

    def test_heur_label_is_not_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"ESET": "HEUR:Trojan.Win32.Zbot"})
        )
        self.assertNotEqual(s["verdict"], "grey")

    def test_malicious_keyword_is_not_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Kaspersky": "Malicious.Win32.Foo"})
        )
        self.assertNotEqual(s["verdict"], "grey")

    def test_riskware_is_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Kaspersky": "Riskware.Win32.Crack"})
        )
        self.assertEqual(s["verdict"], "grey")

    def test_hacktool_is_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"ESET": "HackTool:Win32/Keygen"})
        )
        self.assertEqual(s["verdict"], "grey")

    def test_substring_grey_does_not_trigger(self):
        # "adware" must not match inside "badware"; "miner" not inside "mineral".
        for label in ("Trojan.Win32.Badware", "Trojan.Win32.Mineral"):
            s = rpt.summarise_file(
                file_report(malicious=1, undetected=69, hits={"Kaspersky": label})
            )
            self.assertNotEqual(s["verdict"], "grey", label)

    def test_mixed_grey_and_malware_is_not_grey(self):
        hits = {
            "Kaspersky": "Riskware.Win32.Crack",
            "ESET-NOD32": "Trojan.Win32.Zbot",
        }
        s = rpt.summarise_file(file_report(malicious=2, undetected=68, hits=hits))
        self.assertNotEqual(s["verdict"], "grey")


# --------------------------------------------------------------------------
# 2.5 suspicious detections
# --------------------------------------------------------------------------


class TestSuspiciousDetections(unittest.TestCase):
    def test_suspicious_only_is_suspicious_not_malicious(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 2, "undetected": 68, "harmless": 0},
                sus_hits={"Kaspersky": "Suspicious", "ESET": "Suspicious"},
            )
        )
        self.assertEqual(s["verdict"], "suspicious")

    def test_suspicious_reasons_are_visible(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 1, "undetected": 69, "harmless": 0},
                sus_hits={"Kaspersky": "Heur.Behaviour"},
            )
        )
        self.assertTrue(any("not confirmed" in r for r in s["reasons"]))

    def test_suspicious_detections_separate_from_malicious(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 1, "suspicious": 1, "undetected": 68, "harmless": 0},
                mal_hits={"Kaspersky": "Trojan.Win32.Zbot"},
                sus_hits={"ESET": "Suspicious behaviour"},
            )
        )
        self.assertEqual(len(s["detections"]), 1)
        self.assertEqual(len(s["suspicious_detections"]), 1)

    def test_noisy_suspicious_only_is_unknown(self):
        s = rpt.summarise_file(
            report_with_stats(
                {"malicious": 0, "suspicious": 1, "undetected": 69, "harmless": 0},
                sus_hits={"Bkav": "Suspicious"},
            )
        )
        self.assertEqual(s["verdict"], "unknown")


# --------------------------------------------------------------------------
# 2.6 engine reputation
# --------------------------------------------------------------------------


class TestEngineReputation(unittest.TestCase):
    def test_unknown_engine_counts_as_credible(self):
        s = rpt.summarise_file(
            file_report(
                malicious=2,
                undetected=68,
                hits={"Totally-New-Engine": "Trojan.Win32.Zbot", "Another": "Win32/Zbot"},
            )
        )
        self.assertEqual(s["verdict"], "malicious")

    def test_noisy_engine_alone_is_grey(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Bkav": "Trojan.Win32.Zbot"})
        )
        self.assertEqual(s["verdict"], "grey")

    def test_former_false_positive_engines_are_credible(self):
        for engine in ("CrowdStrike Falcon", "SentinelOne", "APEX", "SecureAge"):
            self.assertNotIn(engine, rpt.NOISY_ENGINES)

    def test_reason_names_the_noisy_engine(self):
        s = rpt.summarise_file(
            file_report(malicious=1, undetected=69, hits={"Bkav": "Trojan.Win32.Zbot"})
        )
        self.assertTrue(any("low-signal" in r for r in s["reasons"]))


# --------------------------------------------------------------------------
# 3. URL / domain / IP
# --------------------------------------------------------------------------


class TestUrlDomainIp(unittest.TestCase):
    def test_redirect_compares_against_original_url(self):
        payload = url_report(0, url="https://short.example/abc")
        payload["data"]["attributes"]["last_final_url"] = "https://evil.example/landing"
        s = rpt.summarise_url(payload)
        self.assertTrue(any("redirects to" in r for r in s["reasons"]))

    def test_no_redirect_when_url_unchanged(self):
        payload = url_report(0, url="https://example.com/x")
        payload["data"]["attributes"]["last_final_url"] = "https://example.com/x"
        s = rpt.summarise_url(payload)
        self.assertFalse(any("redirects to" in r for r in s["reasons"]))

    def test_no_false_redirect_from_object_id(self):
        # Object id is base64 of the URL and always differs from it; comparing
        # against it used to report a phantom redirect on every single URL.
        payload = url_report(0, url="https://example.com/x")
        payload["data"]["attributes"].pop("last_final_url", None)
        s = rpt.summarise_url(payload)
        self.assertFalse(any("redirects to" in r for r in s["reasons"]))

    def test_url_trailing_slash_not_a_redirect(self):
        payload = url_report(0, url="https://example.com")
        payload["data"]["attributes"]["last_final_url"] = "https://example.com/"
        s = rpt.summarise_url(payload)
        self.assertFalse(any("redirects to" in r for r in s["reasons"]))

    def test_url_all_timeouts_is_unknown(self):
        payload = url_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0,
            "timeout": 70,
        }
        self.assertEqual(rpt.summarise_url(payload)["verdict"], "unknown")

    def test_domain_all_failures_is_unknown(self):
        payload = domain_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0,
            "failure": 70,
        }
        self.assertEqual(rpt.summarise_domain(payload)["verdict"], "unknown")

    def test_domain_suspicious_only(self):
        payload = domain_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 0, "suspicious": 2, "undetected": 68, "harmless": 0,
        }
        self.assertEqual(rpt.summarise_domain(payload)["verdict"], "suspicious")

    def test_domain_too_few_completed_is_unknown(self):
        payload = domain_report(0, undetected=2)
        self.assertEqual(rpt.summarise_domain(payload)["verdict"], "unknown")

    def test_missing_stats_is_unknown(self):
        payload = {"data": {"id": "example.com", "attributes": {}}}
        self.assertEqual(rpt.summarise_domain(payload)["verdict"], "unknown")

    def test_malformed_response_is_unknown(self):
        for payload in (None, {}, {"data": None}, {"data": {"attributes": None}}, "junk", []):
            s = rpt.summarise_file(payload)
            self.assertEqual(s["verdict"], "unknown", payload)

    def test_malformed_stat_values_do_not_crash(self):
        payload = file_report(0, undetected=0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": "many", "suspicious": None, "undetected": [], "harmless": "3",
        }
        s = rpt.summarise_file(payload)
        self.assertIn(s["verdict"], ("unknown", "clean"))

    def test_ip_suspicious(self):
        payload = {
            "data": {
                "id": "1.2.3.4",
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0, "suspicious": 1, "undetected": 70, "harmless": 0,
                    },
                    "last_analysis_results": {
                        "Kaspersky": {"category": "suspicious", "result": "Spam source"}
                    },
                },
            }
        }
        self.assertEqual(rpt.summarise_ip(payload)["verdict"], "suspicious")

    def test_summarise_rejects_unknown_kind(self):
        with self.assertRaises(ValueError):
            rpt.summarise({}, "nonsense")


# --------------------------------------------------------------------------
# 4.1 rate limiter concurrency
# --------------------------------------------------------------------------


class TestRateLimiterConcurrency(unittest.TestCase):
    def test_cross_process_limit_is_respected(self):
        """Ten independent processes must not exceed the shared budget."""
        script = (
            "import sys, pathlib; sys.path.insert(0, %r);"
            "import vtclient;"
            "rl = vtclient.RateLimiter(pathlib.Path(sys.argv[1]), per_minute=5, window=60);"
            "\ntry:\n"
            "    rl.acquire(wait=False); print('OK')\n"
            "except vtclient.VTError:\n"
            "    print('BLOCKED')\n"
        ) % str(HERE)
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp) / "rl.json"
            procs = [
                subprocess.Popen(
                    [sys.executable, "-c", script, str(state)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for _ in range(10)
            ]
            outs = [p.communicate(timeout=60)[0].strip() for p in procs]
        self.assertEqual(outs.count("OK"), 5, outs)
        self.assertEqual(outs.count("BLOCKED"), 5, outs)

    def test_no_lost_updates_under_concurrency(self):
        script = (
            "import sys, pathlib; sys.path.insert(0, %r);"
            "import vtclient;"
            "rl = vtclient.RateLimiter(pathlib.Path(sys.argv[1]), per_minute=100, window=60);"
            "rl.acquire()\n"
        ) % str(HERE)
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp) / "rl.json"
            procs = [
                subprocess.Popen([sys.executable, "-c", script, str(state)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                for _ in range(12)
            ]
            for p in procs:
                p.communicate(timeout=60)
            stamps = json.loads(state.read_text())
        self.assertEqual(len(stamps), 12)

    def test_corrupted_state_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp) / "rl.json"
            state.write_text("{not json at all")
            rl = RateLimiter(state, per_minute=1, window=60)
            rl.acquire()  # must not raise
            self.assertTrue(state.read_text())

    def test_corrupted_state_wrong_type_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp) / "rl.json"
            state.write_text('{"a": 1}')
            RateLimiter(state, per_minute=1).acquire()

    def test_future_timestamps_do_not_wedge_limiter(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp) / "rl.json"
            state.write_text(json.dumps([time.time() + 10_000]))
            rl = RateLimiter(state, per_minute=1, window=60)
            rl.acquire(wait=False)

    def test_non_numeric_entries_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp) / "rl.json"
            state.write_text(json.dumps(["x", None, True, time.time()]))
            RateLimiter(state, per_minute=2).acquire(wait=False)


# --------------------------------------------------------------------------
# 4.2 cache concurrency
# --------------------------------------------------------------------------


class TestCacheConcurrency(unittest.TestCase):
    def test_unique_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Cache(tmp, ttl=60)
            for i in range(20):
                c.put(f"key{i:02d}", {"n": i})
            leftovers = [p for p in pathlib.Path(tmp).rglob(".tmp-*")]
            self.assertEqual(leftovers, [])
            for i in range(20):
                self.assertEqual(c.get(f"key{i:02d}"), {"n": i})

    def test_concurrent_writes_do_not_corrupt(self):
        script = (
            "import sys, pathlib; sys.path.insert(0, %r);"
            "import vtclient;"
            "c = vtclient.Cache(sys.argv[1], ttl=60);"
            "c.put('sharedkey', {'pid': sys.argv[2]})\n"
        ) % str(HERE)
        with tempfile.TemporaryDirectory() as tmp:
            procs = [
                subprocess.Popen([sys.executable, "-c", script, tmp, str(i)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                for i in range(8)
            ]
            for p in procs:
                p.communicate(timeout=60)
            c = Cache(tmp, ttl=60)
            value = c.get("sharedkey")
        self.assertIsInstance(value, dict)
        self.assertIn("pid", value)

    def test_corrupted_entry_is_a_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Cache(tmp, ttl=60)
            path = c._path("abc123")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{half written")
            self.assertIsNone(c.get("abc123"))

    def test_ttl_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Cache(tmp, ttl=0.001)
            c.put("abc123", {"a": 1})
            time.sleep(0.01)
            self.assertIsNone(c.get("abc123"))

    def test_path_traversal_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Cache(tmp, ttl=60)
            self.assertIsNone(c.get("../../etc/passwd"))
            c.put("../../etc/passwd", {"x": 1})  # silently ignored

    def test_non_serialisable_value_does_not_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Cache(tmp, ttl=60)
            c.put("abc123", {"bad": object()})


# --------------------------------------------------------------------------
# 4.3 HTTP retries
# --------------------------------------------------------------------------


class TestRetries(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _client(self, routes, retries=2):
        t = FakeTransport(routes)
        c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=retries, transport=t)
        c._sleep = lambda *_: None
        return c, t

    def test_retry_after_numeric(self):
        c, t = self._client({"/files/": (429, {"error": "quota"})})
        slept = []
        c._sleep = slept.append
        with self.assertRaises(VTError):
            c.file_report("a" * 64)
        self.assertEqual(len(t.calls), 3)  # initial + 2 retries
        self.assertTrue(all(s == vtclient.DEFAULT_RETRY_AFTER for s in slept), slept)

    def test_retry_after_http_date(self):
        import email.utils

        future = email.utils.formatdate(time.time() + 20, usegmt=True)
        t = FakeTransport({"/files/": (429, {"error": "quota"})})
        t_headers = {"Retry-After": future}

        class HeaderTransport(FakeTransport):
            def __call__(self, method, url, headers, body, timeout):
                self.calls.append({"method": method, "url": url})
                return 429, t_headers, b'{"error": "quota"}'

        c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=1,
               transport=HeaderTransport())
        slept = []
        c._sleep = slept.append
        with self.assertRaises(VTError):
            c.file_report("a" * 64)
        self.assertTrue(slept)
        self.assertGreater(slept[0], 0)
        self.assertLessEqual(slept[0], 60)

    def test_retry_after_respected_numeric(self):
        class T(FakeTransport):
            def __call__(self, method, url, headers, body, timeout):
                self.calls.append({"method": method, "url": url})
                return 429, {"Retry-After": "7"}, b"{}"

        c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=1, transport=T())
        slept = []
        c._sleep = slept.append
        with self.assertRaises(VTError):
            c.file_report("a" * 64)
        self.assertEqual(slept, [7.0])

    def test_502_and_503_are_retried(self):
        for status in (500, 502, 503, 504):
            t = FakeTransport({"/files/": (status, {"error": "boom"})})
            c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=1, transport=t)
            c._sleep = lambda *_: None
            with self.assertRaises(VTError):
                c.file_report("a" * 64)
            self.assertEqual(len(t.calls), 2, status)

    def test_400_is_not_retried(self):
        t = FakeTransport({"/files/": (400, {"error": "bad request"})})
        c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=3, transport=t)
        c._sleep = lambda *_: None
        with self.assertRaises(VTError):
            c.file_report("a" * 64)
        self.assertEqual(len(t.calls), 1)

    def test_403_is_not_retried(self):
        t = FakeTransport({"/files/": (403, {"error": "forbidden"})})
        c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=3, transport=t)
        c._sleep = lambda *_: None
        with self.assertRaises(vtclient.AuthError):
            c.file_report("a" * 64)
        self.assertEqual(len(t.calls), 1)

    def test_network_error_is_retried_then_raised(self):
        class Failing:
            def __init__(self):
                self.n = 0

            def __call__(self, *a, **kw):
                self.n += 1
                raise VTError("network error: connection reset")

        f = Failing()
        c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=2, transport=f)
        c._sleep = lambda *_: None
        with self.assertRaises(VTError):
            c.file_report("a" * 64)
        self.assertEqual(f.n, 3)

    def test_network_error_then_success(self):
        class Flaky:
            def __init__(self):
                self.n = 0

            def __call__(self, *a, **kw):
                self.n += 1
                if self.n == 1:
                    raise VTError("network error: reset")
                return 200, {}, json.dumps(file_report()).encode()

        f = Flaky()
        c = VT("k", cache_dir=self.tmp.name, per_minute=0, retries=2, transport=f)
        c._sleep = lambda *_: None
        out = c.file_report("a" * 64)
        self.assertEqual(out["data"]["type"], "file")

    def test_retry_respects_rate_limiter(self):
        t = FakeTransport({"/files/": (500, {"error": "boom"})})
        c = VT("k", cache_dir=self.tmp.name, per_minute=2, retries=2, transport=t)
        c._sleep = lambda *_: None
        # The limiter's own wait must be mocked too, otherwise this test would
        # sit in a real 60-second sliding window.
        c.limiter.acquire = lambda wait=True: 0.0
        with self.assertRaises(VTError):
            c.file_report("a" * 64)
        self.assertEqual(len(t.calls), 3)  # every attempt went through the limiter
        self.assertEqual(c.limiter.per_minute, 2)


# --------------------------------------------------------------------------
# 4.4 multipart
# --------------------------------------------------------------------------


class TestMultipart(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_filename_header_injection_blocked(self):
        body, _ctype = vtclient._multipart(
            {}, {"file": ('evil"\r\nX-Injected: 1\r\n\r\n.txt', b"data")}
        )
        text = body.decode("utf-8", "replace")
        self.assertNotIn("X-Injected: 1\r\n", text)
        self.assertEqual(text.count("Content-Disposition"), 1)

    def test_filename_newlines_stripped(self):
        body, _ = vtclient._multipart({}, {"file": ("a\nb\rc.bin", b"x")})
        self.assertNotIn(b"a\nb", body)

    def test_filename_quotes_escaped(self):
        body, _ = vtclient._multipart({}, {"file": ('my"file".bin', b"x")})
        text = body.decode("utf-8", "replace")
        self.assertIn("my_file_.bin", text)

    def test_upload_uses_sanitised_name(self):
        path = pathlib.Path(self.tmp.name) / 'we"ird\nname.bin'
        path.write_bytes(b"MZ payload")
        t = FakeTransport({"/files": (200, {"data": {"id": "an1"}})})
        c = make_client(t, self.tmp.name)
        c.upload_file(str(path))
        body = t.calls[0]["body"]
        self.assertNotIn(b"\nname.bin", body)
        self.assertIn(b"MZ payload", body)

    def test_upload_size_boundary_allowed(self):
        path = pathlib.Path(self.tmp.name) / "exact.bin"
        path.write_bytes(b"x" * 10)
        t = FakeTransport({"/files": (200, {"data": {"id": "an1"}})})
        c = make_client(t, self.tmp.name)
        original = vtclient.FREE_UPLOAD_LIMIT
        vtclient.FREE_UPLOAD_LIMIT = 10
        try:
            c.upload_file(str(path))  # exactly at the limit: allowed
        finally:
            vtclient.FREE_UPLOAD_LIMIT = original

    def test_upload_size_boundary_rejected(self):
        path = pathlib.Path(self.tmp.name) / "over.bin"
        path.write_bytes(b"x" * 11)
        c = make_client(FakeTransport(), self.tmp.name)
        original = vtclient.FREE_UPLOAD_LIMIT
        vtclient.FREE_UPLOAD_LIMIT = 10
        try:
            with self.assertRaises(VTError):
                c.upload_file(str(path))
        finally:
            vtclient.FREE_UPLOAD_LIMIT = original

    def test_upload_empty_file_rejected(self):
        path = pathlib.Path(self.tmp.name) / "empty.bin"
        path.write_bytes(b"")
        c = make_client(FakeTransport(), self.tmp.name)
        with self.assertRaises(VTError):
            c.upload_file(str(path))

    def test_upload_directory_rejected(self):
        c = make_client(FakeTransport(), self.tmp.name)
        with self.assertRaises(VTError):
            c.upload_file(self.tmp.name)

    def test_upload_missing_file_rejected(self):
        c = make_client(FakeTransport(), self.tmp.name)
        with self.assertRaises(VTError):
            c.upload_file(str(pathlib.Path(self.tmp.name) / "nope.bin"))


# --------------------------------------------------------------------------
# 4.5 endpoint validation
# --------------------------------------------------------------------------


class TestEndpointValidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_domain_path_traversal_rejected(self):
        c = make_client(FakeTransport(), self.tmp.name)
        for bad in ("../../files/x", "a/b", "example.com/../x", "x?y=1", "x#y"):
            with self.assertRaises(VTError, msg=bad):
                c.domain_report(bad)

    def test_ip_injection_rejected(self):
        c = make_client(FakeTransport(), self.tmp.name)
        for bad in ("1.2.3.4/../x", "1.2.3.4?x", "not-an-ip"):
            with self.assertRaises(VTError, msg=bad):
                c.ip_report(bad)

    def test_hash_injection_rejected(self):
        c = make_client(FakeTransport(), self.tmp.name)
        for bad in ("../../x", "a" * 63, "z" * 64, ""):
            with self.assertRaises(VTError, msg=bad):
                c.file_report(bad)

    def test_url_scheme_restricted(self):
        c = make_client(FakeTransport(), self.tmp.name)
        for bad in ("file:///etc/passwd", "javascript:alert(1)", "ftp://x/y", "http://"):
            with self.assertRaises(VTError, msg=bad):
                c.url_report(bad)

    def test_ipv6_endpoint(self):
        t = FakeTransport({"/ip_addresses/": (200, {"data": {"id": "2001:db8::1",
                                                           "attributes": {}}})})
        c = make_client(t, self.tmp.name)
        c.ip_report("2001:db8::1")
        self.assertIn("2001:db8::1", t.calls[0]["url"])

    def test_analysis_id_validated(self):
        c = make_client(FakeTransport(), self.tmp.name)
        for bad in ("../../x", "a b", "", "x" * 200):
            with self.assertRaises(VTError, msg=bad):
                c.analysis(bad)


# --------------------------------------------------------------------------
# 4.6 API key security
# --------------------------------------------------------------------------


class TestApiKeySecurity(unittest.TestCase):
    def _home(self, text, mode=0o600):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = pathlib.Path(tmp.name) / ".config" / "vt-check"
        cfg.mkdir(parents=True)
        keyfile = cfg / "api_key"
        keyfile.write_text(text)
        os.chmod(keyfile, mode)
        old_home = os.environ.get("HOME")
        old_key = os.environ.pop("VT_API_KEY", None)
        os.environ["HOME"] = tmp.name
        self.addCleanup(lambda: (
            os.environ.__setitem__("HOME", old_home) if old_home else os.environ.pop("HOME", None),
            os.environ.pop("VT_API_KEY", None),
        ))
        return keyfile

    def test_explicit_beats_environment(self):
        os.environ["VT_API_KEY"] = "envkey"
        self.addCleanup(lambda: os.environ.pop("VT_API_KEY", None))
        self.assertEqual(vtclient.load_api_key("explicit"), "explicit")

    def test_environment_beats_file(self):
        self._home("filekey\n")
        os.environ["VT_API_KEY"] = "envkey"
        self.addCleanup(lambda: os.environ.pop("VT_API_KEY", None))
        self.assertEqual(vtclient.load_api_key(None), "envkey")

    def test_world_readable_file_warns(self):
        import contextlib
        import io

        self._home("filekey\n", mode=0o644)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            key = vtclient.load_api_key(None)
        self.assertEqual(key, "filekey")
        self.assertIn("chmod 600", err.getvalue())

    def test_placeholder_rejected(self):
        self._home("YOUR_KEY\n")
        self.assertEqual(vtclient.load_api_key(None), "")

    def test_comment_and_blank_lines_skipped(self):
        self._home("# note\n\nreal_key_value\n")
        self.assertEqual(vtclient.load_api_key(None), "real_key_value")

    def test_key_never_in_repr_or_str(self):
        c = VT("supersecretkey", cache_dir=tempfile.mkdtemp())
        self.assertNotIn("supersecretkey", repr(c))
        self.assertNotIn("supersecretkey", str(c))

    def test_key_never_in_error_message(self):
        key = "s" * 64
        t = FakeTransport({"/files/": (400, {"error": "bad"})})
        c = VT(key, cache_dir=tempfile.mkdtemp(), per_minute=0, transport=t)
        c._sleep = lambda *_: None
        try:
            c.file_report("a" * 64)
        except VTError as exc:
            self.assertNotIn(key, str(exc))

    def test_redact_helper(self):
        key = "k" * 64
        self.assertNotIn(key, vtclient.redact(f"failed with {key}", key))
        self.assertIn("redacted", vtclient.redact(f"failed with {key}", key))

    def test_symlinked_key_file_is_followed(self):
        target = self._home("linkedkey\n")
        link = pathlib.Path(os.environ["HOME"]) / ".config" / "vt-check" / "link"
        os.symlink(target, link)
        self.assertEqual(vtclient.load_api_key(None), "linkedkey")


# --------------------------------------------------------------------------
# 5. CLI behaviour
# --------------------------------------------------------------------------


class TestCli(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("vtcheck_cli2", HERE / "vt-check.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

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

    def test_directory_is_rejected(self):
        code, _out, err = self._run({}, [self.tmp.name])
        self.assertEqual(code, 3)
        self.assertIn("directory", err)

    def test_invalid_domain_is_skipped_with_error(self):
        code, _out, err = self._run({}, ["exa mple.com"])
        self.assertEqual(code, 3)
        self.assertIn("skipped", err)

    def test_ipv4(self):
        payload = {"data": {"id": "1.2.3.4", "attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0,
                                    "undetected": 70, "harmless": 0},
            "last_analysis_results": {}}}}
        code, out, _ = self._run({"/ip_addresses/": (200, payload)}, ["1.2.3.4"])
        self.assertEqual(code, 0)
        self.assertIn("CLEAN", out)

    def test_ipv6(self):
        payload = {"data": {"id": "2001:db8::1", "attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0,
                                    "undetected": 70, "harmless": 0},
            "last_analysis_results": {}}}}
        code, out, _ = self._run({"/ip_addresses/": (200, payload)}, ["2001:db8::1"])
        self.assertEqual(code, 0)
        self.assertIn("CLEAN", out)

    def test_bracketed_ipv6(self):
        payload = {"data": {"id": "2001:db8::1", "attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0,
                                    "undetected": 70, "harmless": 0},
            "last_analysis_results": {}}}}
        code, _out, _ = self._run({"/ip_addresses/": (200, payload)}, ["[2001:db8::1]"])
        self.assertEqual(code, 0)

    def test_malformed_url_is_skipped(self):
        code, _out, err = self._run({}, ["https://"])
        self.assertEqual(code, 3)
        self.assertIn("skipped", err)

    def test_file_scheme_url_is_skipped(self):
        code, _out, err = self._run({}, ["file:///etc/passwd"])
        self.assertEqual(code, 3)
        self.assertIn("skipped", err)

    def test_bulk_partial_failure_does_not_return_success(self):
        listing = pathlib.Path(self.tmp.name) / "list.txt"
        listing.write_text("example.com\nnot a target\nother.com\n")
        code, _out, _err = self._run(
            {"/domains/": (200, domain_report(0))},
            ["--quiet", "-f", str(listing)],
        )
        self.assertEqual(code, 3)

    def test_bulk_all_ok_returns_zero(self):
        listing = pathlib.Path(self.tmp.name) / "list.txt"
        listing.write_text("example.com\nother.com\n")
        code, out, _ = self._run(
            {"/domains/": (200, domain_report(0))},
            ["--quiet", "-f", str(listing)],
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 2)

    def test_json_valid_after_failure(self):
        listing = pathlib.Path(self.tmp.name) / "list.txt"
        listing.write_text("example.com\nnot a target\n")
        code, out, _ = self._run(
            {"/domains/": (200, domain_report(0))},
            ["--json", "-f", str(listing)],
        )
        payload = json.loads(out)
        self.assertIsInstance(payload, list)
        verdicts = {entry["verdict"] for entry in payload}
        self.assertIn("clean", verdicts)
        self.assertIn("error", verdicts)
        self.assertEqual(code, 3)

    def test_csv_includes_failures(self):
        listing = pathlib.Path(self.tmp.name) / "list.txt"
        listing.write_text("example.com\nnot a target\n")
        target = pathlib.Path(self.tmp.name) / "out.csv"
        self._run(
            {"/domains/": (200, domain_report(0))},
            ["-f", str(listing), "--csv", str(target)],
        )
        text = target.read_text()
        self.assertIn("error", text)
        self.assertIn("clean", text)

    def test_csv_unwritable_path_fails_without_crashing(self):
        # A requested artifact that could not be written is an error, so the
        # exit code must reflect it even though the lookups themselves worked.
        code, _out, err = self._run(
            {"/domains/": (200, domain_report(0))},
            ["example.com", "--csv", "/proc/nope/out.csv"],
        )
        self.assertEqual(code, 3)
        self.assertIn("cannot write", err)

    def test_unreadable_list_file_is_an_error(self):
        code, _out, err = self._run({}, ["-f", "/proc/definitely/not/here"])
        self.assertEqual(code, 3)
        self.assertIn("cannot read", err)

    def test_exit_codes(self):
        # --refresh: each case reuses the same URL, and the cache would
        # otherwise replay the first verdict.
        cases = [(0, 0), (2, 1), (3, 2)]
        for malicious, expected in cases:
            payload = domain_report(malicious)
            code, _out, _ = self._run(
                {"/domains/": (200, payload)}, ["--refresh", "example.com"]
            )
            self.assertEqual(code, expected, malicious)

    def test_grey_exits_one(self):
        payload = domain_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 1, "suspicious": 0, "undetected": 69, "harmless": 0,
        }
        payload["data"]["attributes"]["last_analysis_results"] = {
            "Kaspersky": {"category": "malicious", "result": "Riskware.Win32.Crack"}
        }
        code, _out, _ = self._run({"/domains/": (200, payload)}, ["example.com"])
        self.assertEqual(code, 1)

    def test_malformed_api_response_does_not_crash(self):
        for payload in ({"data": None}, {}, {"data": {"attributes": {}}}):
            code, out, _ = self._run({"/domains/": (200, payload)}, ["example.com"])
            self.assertEqual(code, 0)
            self.assertIn("UNKNOWN", out)

    def test_quiet_shows_completed_denominator(self):
        payload = file_report(0, undetected=60, timeout=10, sha="c" * 64)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
            fh.write(b"MZ")
            path = fh.name
        try:
            digest = vtclient.sha256_file(path)
            payload["data"]["id"] = digest
            payload["data"]["attributes"]["sha256"] = digest
            code, out, _ = self._run({f"/files/{digest}": (200, payload)}, ["--quiet", path])
            self.assertEqual(code, 0)
            self.assertIn("0/60", out)
        finally:
            os.unlink(path)

    def test_upload_flag_still_opt_in(self):
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
            fh.write(b"MZ")
            path = fh.name
        try:
            code, _out, _ = self._run({}, [path])
            self.assertEqual(code, 0)
            methods = [c["method"] for c in self.transport.calls]
            self.assertNotIn("POST", methods)
        finally:
            os.unlink(path)


# --------------------------------------------------------------------------
# statistics / results reconciliation
# --------------------------------------------------------------------------


class TestReconciliation(unittest.TestCase):
    """The aggregate stats and the per-engine detail must never disagree in a
    way that hides a detection or invents one."""

    def test_detection_missing_from_stats_is_not_clean(self):
        # The dangerous direction: detail shows malware, stats say none.
        s = rpt.summarise_file(
            file_report(
                malicious=0,
                undetected=70,
                hits={"Kaspersky": "Trojan.Win32.Zbot"},
            )
        )
        self.assertNotEqual(s["verdict"], "clean")
        self.assertIn(s["verdict"], ("suspicious", "malicious"))

    def test_detection_missing_from_stats_is_mentioned(self):
        s = rpt.summarise_file(
            file_report(malicious=0, undetected=70, hits={"Kaspersky": "X"})
        )
        self.assertTrue(any("higher count" in r for r in s["reasons"]), s["reasons"])

    def test_stats_without_detail_are_still_counted(self):
        # 5 malicious engines but the detail block was not returned.
        s = rpt.summarise_file(file_report(malicious=5, undetected=65))
        self.assertIn(s["verdict"], ("malicious", "suspicious"))
        self.assertNotEqual(s["verdict"], "clean")

    def test_stats_without_detail_are_not_discounted_as_noisy(self):
        # Unattributable detections must not be assumed to be Bkav-style noise.
        s = rpt.summarise_file(file_report(malicious=3, undetected=67))
        self.assertEqual(s["verdict"], "malicious")

    def test_unattributed_detections_block_grey(self):
        # One grey-flagged engine plus two unattributed detections: the
        # unattributed ones could be anything, so this cannot be called grey.
        payload = file_report(
            malicious=3,
            undetected=67,
            hits={"Kaspersky": "Riskware.Win32.Crack"},
        )
        s = rpt.summarise_file(payload)
        self.assertNotEqual(s["verdict"], "grey")

    def test_noisy_discount_applies_to_domains(self):
        payload = domain_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 3, "suspicious": 0, "undetected": 60, "harmless": 0,
        }
        payload["data"]["attributes"]["last_analysis_results"] = {
            engine: {"category": "malicious", "result": "malware"}
            for engine in ("Bkav", "Zillya", "VBA32")
        }
        self.assertEqual(rpt.summarise_domain(payload)["verdict"], "grey")

    def test_noisy_discount_applies_to_urls(self):
        payload = url_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 3, "suspicious": 0, "undetected": 60, "harmless": 0,
        }
        payload["data"]["attributes"]["last_analysis_results"] = {
            engine: {"category": "malicious", "result": "phishing"}
            for engine in ("Bkav", "Zillya", "VBA32")
        }
        self.assertEqual(rpt.summarise_url(payload)["verdict"], "grey")

    def test_grey_survives_a_noisy_engine_in_the_mix(self):
        payload = domain_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 2, "suspicious": 0, "undetected": 60, "harmless": 0,
        }
        payload["data"]["attributes"]["last_analysis_results"] = {
            "Kaspersky": {"category": "malicious", "result": "Riskware.Win32.Crack"},
            "Bkav": {"category": "malicious", "result": "Riskware.Win32.Crack"},
        }
        self.assertEqual(rpt.summarise_domain(payload)["verdict"], "grey")

    def test_credible_host_detections_are_malicious(self):
        payload = domain_report(0)
        payload["data"]["attributes"]["last_analysis_stats"] = {
            "malicious": 3, "suspicious": 0, "undetected": 60, "harmless": 0,
        }
        payload["data"]["attributes"]["last_analysis_results"] = {
            "Kaspersky": {"category": "malicious", "result": "Trojan.Win32.Zbot"},
            "ESET-NOD32": {"category": "malicious", "result": "Win32/Mirai"},
            "Sophos": {"category": "malicious", "result": "Troj/Agent"},
        }
        self.assertEqual(rpt.summarise_domain(payload)["verdict"], "malicious")


class TestStatValidation(unittest.TestCase):
    """Corrupt statistics must not be coerced into a confident verdict."""

    def _one(self, stats):
        payload = file_report(0, undetected=0)
        payload["data"]["attributes"]["last_analysis_stats"] = stats
        return rpt.summarise_file(payload)

    def test_boolean_is_not_one(self):
        s = self._one({"malicious": True, "undetected": 70})
        self.assertEqual(s["verdict"], "unknown")

    def test_negative_is_rejected(self):
        s = self._one({"malicious": -5, "undetected": 70})
        self.assertEqual(s["verdict"], "unknown")

    def test_non_numeric_is_rejected(self):
        s = self._one({"malicious": "many", "undetected": 70})
        self.assertEqual(s["verdict"], "unknown")

    def test_nan_is_rejected(self):
        s = self._one({"malicious": float("nan"), "undetected": 70})
        self.assertEqual(s["verdict"], "unknown")

    def test_absurd_count_is_rejected(self):
        s = self._one({"undetected": 10 ** 9})
        self.assertEqual(s["verdict"], "unknown")
        self.assertTrue(any("implausible" in r for r in s["reasons"]), s["reasons"])

    def test_absent_statistics_are_not_clean(self):
        s = self._one({})
        self.assertEqual(s["verdict"], "unknown")

    def test_plausible_clean_still_works(self):
        s = self._one({"malicious": 0, "suspicious": 0, "undetected": 70, "harmless": 0})
        self.assertEqual(s["verdict"], "clean")


# --------------------------------------------------------------------------
# final-pass regressions: exit codes, redaction, upload, IDN
# --------------------------------------------------------------------------


class TestUsageExitCode(unittest.TestCase):
    """Exit 2 means malicious, so CLI usage errors must not use it."""

    def _main(self, argv):
        spec = importlib.util.spec_from_file_location(
            "vtcheck_cli_usage", HERE / "vt-check.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        try:
            return module.main(argv, client=object())
        except SystemExit as exc:
            return exc.code

    def test_unknown_flag_is_not_malicious(self):
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(
            io.StringIO()
        ):
            code = self._main(["--definitely-not-a-flag", "example.com"])
        self.assertEqual(code, 3)

    def test_negative_per_minute_is_rejected(self):
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(
            io.StringIO()
        ):
            code = self._main(["--per-minute", "-1", "example.com"])
        self.assertEqual(code, 3)

    def test_negative_ttl_is_rejected(self):
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(
            io.StringIO()
        ):
            code = self._main(["--ttl", "-1", "example.com"])
        self.assertEqual(code, 3)

    def test_zero_timeout_is_rejected(self):
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(
            io.StringIO()
        ):
            code = self._main(["--timeout", "0", "example.com"])
        self.assertEqual(code, 3)

    def test_premium_requires_upload(self):
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(
            io.StringIO()
        ):
            code = self._main(["--premium", "example.com"])
        self.assertEqual(code, 3)


class TestRedactionKeepsHashes(unittest.TestCase):
    def test_file_hash_is_not_redacted(self):
        digest = "a" * 64
        out = vtclient.redact(f"lookup failed for /files/{digest}", "k" * 64)
        self.assertIn(digest, out)

    def test_known_key_is_redacted(self):
        key = "b" * 64
        out = vtclient.redact(f"request used {key}", key)
        self.assertNotIn(key, out)

    def test_no_key_leaves_text_untouched(self):
        digest = "c" * 64
        self.assertIn(digest, vtclient.redact(f"/files/{digest}"))


class TestUploadBody(unittest.TestCase):
    def test_streamed_body_matches_in_memory_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "sample.bin"
            data = bytes(range(256)) * 300
            path.write_bytes(data)
            got, ctype = vtclient._multipart_from_file(
                "file", path.name, path, boundary="B"
            )
            want, want_ctype = vtclient._multipart(
                {}, {"file": (path.name, data)}, boundary="B"
            )
            self.assertEqual(ctype, want_ctype)
            self.assertEqual(bytes(got), want)

    def test_filename_injection_is_neutralised(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "sample.bin"
            path.write_bytes(b"data")
            body, _ = vtclient._multipart_from_file(
                "file", 'a"b\r\nX-Evil: 1', path, boundary="B"
            )
            self.assertNotIn(b"\r\nX-Evil:", body)

    def test_empty_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "empty.bin"
            path.write_bytes(b"")
            client = VT("testkey", cache_dir=tmp, per_minute=0,
                        transport=lambda *a, **k: (200, {}, b"{}"))
            with self.assertRaises(VTError):
                client.upload_file(path)


class TestAnalysisTerminalStates(unittest.TestCase):
    def _client(self, status):
        payload = {"data": {"attributes": {"status": status}}}
        return VT(
            "testkey",
            cache_dir=tempfile.mkdtemp(),
            per_minute=0,
            transport=lambda *a, **k: (200, {}, json.dumps(payload).encode()),
        )

    def test_failed_status_raises(self):
        client = self._client("failed")
        client._sleep = lambda *_: None
        with self.assertRaises(VTError):
            client.wait_analysis("abc", timeout=30, interval=0)

    def test_completed_status_returns(self):
        client = self._client("completed")
        client._sleep = lambda *_: None
        data = client.wait_analysis("abc", timeout=30, interval=0)
        self.assertEqual(data["data"]["attributes"]["status"], "completed")

    def test_pending_then_timeout_raises(self):
        client = self._client("in-progress")
        client._sleep = lambda *_: None
        with self.assertRaises(VTError):
            client.wait_analysis("abc", timeout=0.01, interval=0)


class TestDomainIdn(unittest.TestCase):
    def test_idn_is_converted_to_punycode(self):
        self.assertEqual(vtclient.validate_domain("münchen.de"), "xn--mnchen-3ya.de")

    def test_ascii_domain_unchanged(self):
        self.assertEqual(vtclient.validate_domain("example.com"), "example.com")

    def test_trailing_dot_stripped(self):
        self.assertEqual(vtclient.validate_domain("example.com."), "example.com")

    def test_punycode_input_is_stable(self):
        name = "xn--mnchen-3ya.de"
        self.assertEqual(vtclient.validate_domain(name), name)


class TestUrlNormalisationIpv6(unittest.TestCase):
    def test_bracketed_host_with_port_stays_unambiguous(self):
        with_port = rpt._norm_url("https://[2001:db8::1]:8080/p")
        without = rpt._norm_url("https://[2001:db8::1:8080]/p")
        self.assertNotEqual(with_port, without)

    def test_default_port_is_dropped(self):
        self.assertEqual(
            rpt._norm_url("https://example.com:443/p"),
            rpt._norm_url("https://example.com/p"),
        )


class TestAuthFailureMidBulk(unittest.TestCase):
    def test_json_output_still_valid_when_auth_fails(self):
        import contextlib
        import io

        def transport(method, url, headers, body, timeout):
            raise AuthError("API key rejected (401/403)")

        client = VT("testkey", cache_dir=tempfile.mkdtemp(), per_minute=0,
                    transport=transport)
        spec = importlib.util.spec_from_file_location(
            "vtcheck_cli_auth", HERE / "vt-check.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = module.main(["example.com", "example.org", "--json"], client=client)
        self.assertEqual(code, 3)
        parsed = json.loads(out.getvalue())
        # An auth failure aborts the run, but the output must still be valid
        # JSON and must record the failure rather than disappearing.
        self.assertTrue(parsed)
        self.assertEqual(parsed[0]["verdict"], "error")
        self.assertIn("401", parsed[0]["reasons"][0])


if __name__ == "__main__":
    unittest.main()
