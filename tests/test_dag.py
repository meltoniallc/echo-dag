"""Unit tests for echo_dag.dag (Merkle DAG canonicalization, SHA-256, acyclicity, tamper checks)."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from echo_dag import dag


def _build_wsl_unc(host: str, tail: str) -> str:
    return "\\" * 2 + host + "\\" + tail


class TestEchoDag(unittest.TestCase):
    def test_canonicalization_and_domain_separated_hash_stability(self) -> None:
        t1 = "Hello  \r\nWorld\t \n"
        t2 = "Hello\nWorld\n"
        self.assertEqual(dag.canonical_text(t1), dag.canonical_text(t2))

        h1 = dag.hash_node("L0_EXEMPLAR", {"b": 2, "a": 1}, [])
        h2 = dag.hash_node("L0_EXEMPLAR", {"a": 1, "b": 2}, [])
        h3 = dag.hash_node("L1_QUARANTINE", {"a": 1, "b": 2}, [])
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)

    def test_composite_root_is_order_independent_over_l2_leaves(self) -> None:
        c = {"stages": [{"name": "a"}]}
        s = {"attacks": [{"target_synopsis_hash": "x"}]}
        files = {"SKILL.md": "11" * 32}
        r1 = dag.hash_composite_root("web-extraction", 1, c, s, ["aaa", "bbb", "ccc", "ddd"], files)
        r2 = dag.hash_composite_root("web-extraction", 1, c, s, ["ddd", "aaa", "ccc", "bbb"], files)
        r3 = dag.hash_composite_root("web-extraction", 2, c, s, ["aaa", "bbb", "ccc", "ddd"], files)
        r4 = dag.hash_composite_root("web-extraction", 1, c, s, ["aaa", "bbb", "ccc", "ddd"], {"SKILL.md": "22" * 32})
        self.assertEqual(r1, r2)
        self.assertNotEqual(r1, r3)
        self.assertNotEqual(r1, r4)

    def test_default_state_dir_env_override(self) -> None:
        with mock.patch.dict(os.environ, {"ECHO_DAG_STATE_DIR": "/tmp/custom-echo-dag-state"}, clear=False):
            self.assertEqual(dag.default_state_dir(), Path("/tmp/custom-echo-dag-state"))
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ECHO_DAG_STATE_DIR", None)
            self.assertEqual(dag.default_state_dir(), Path.home() / ".local" / "state" / "echo-dag")

    def test_top_level_package_exports(self) -> None:
        import echo_dag

        self.assertEqual(echo_dag.__version__, "0.1.0")
        self.assertIs(echo_dag.EchoLedger, dag.EchoLedger)
        self.assertTrue(callable(echo_dag.quarantine_node))
        self.assertTrue(callable(echo_dag.seal_composite))
        self.assertIn("EchoLedger", dir(echo_dag))

    def test_strict_parent_layers_zero_width_strip_and_state_outside_git(self) -> None:
        self.assertEqual(dag.canonical_text("ig\u200bnore\ufeff test"), "ignore test\n")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = dag.EchoLedger(tmp_path / "state")
            n0 = ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/x", "content": "raw"})
            # I3: L2 cannot skip L1 quarantine
            with self.assertRaises(dag.EchoDagError) as ctx:
                ledger.add_node("L2_SYNOPSIS", {"synopsis": "skip"}, parents=[n0["hash"]])
            self.assertEqual(ctx.exception.code, "LAYER_VIOLATION")

            # I3: dag.json tampering detected even when events.jsonl exists
            ledger.dag_path.write_text('{"nodes": {}}', encoding="utf-8")
            with self.assertRaises(dag.EchoDagError) as ctx_dag:
                ledger.verify_integrity()
            self.assertEqual(ctx_dag.exception.code, "DAG_SNAPSHOT_DRIFT")

            # I4: state_dir inside any Git repository rejected
            git_repo = tmp_path / "sample-repo"
            git_repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=git_repo, check=True)
            with self.assertRaises(dag.EchoDagError) as ctx_git:
                dag.EchoLedger(git_repo / ".tmp-illegal-state").ensure_dirs()
            self.assertEqual(ctx_git.exception.code, "STATE_INSIDE_GIT")

    def test_ledger_monotonic_layers_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = dag.EchoLedger(Path(tmp))
            n0 = ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/a", "content": "raw"})
            n1 = ledger.add_node("L1_QUARANTINE", {"verdict": "PASS", "predicate_q": 1}, parents=[n0["hash"]])
            n2 = ledger.add_node("L2_SYNOPSIS", {"synopsis": "dense"}, parents=[n1["hash"]])

            # Idempotent re-add returns exact same hash
            n0_again = ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/a", "content": "raw"})
            self.assertEqual(n0["hash"], n0_again["hash"])

            # Reject reverse layer edge (L2 -> L1 or L1 -> L0)
            with self.assertRaises(dag.EchoDagError) as ctx:
                ledger.add_node("L1_QUARANTINE", {"verdict": "PASS"}, parents=[n2["hash"]])
            self.assertEqual(ctx.exception.code, "LAYER_VIOLATION")

            # Integrity passes cleanly
            res = ledger.verify_integrity()
            self.assertEqual(res["status"], "PASS")
            self.assertEqual(res["node_count"], 3)

            # Tamper events.jsonl payload -> first catches DAG_SNAPSHOT_DRIFT; if dag.json removed, catches HASH_MISMATCH
            lines = ledger.events_path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[0])
            tampered["payload"]["content"] = "mutated"
            lines[0] = json.dumps(tampered)
            ledger.events_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            with self.assertRaises(dag.EchoDagError) as ctx_drift:
                ledger.verify_integrity()
            self.assertEqual(ctx_drift.exception.code, "DAG_SNAPSHOT_DRIFT")

            ledger.dag_path.unlink()
            with self.assertRaises(dag.EchoDagError) as ctx2:
                ledger.verify_integrity()
            self.assertEqual(ctx2.exception.code, "HASH_MISMATCH")

    def test_kahn_cycle_detection_rejects_circular_graph(self) -> None:
        # Build 4 valid L2 nodes plus two L3 nodes superseding each other in a cycle
        l0s = {f"0{i}" * 32: {"hash": f"0{i}" * 32, "layer": "L0_EXEMPLAR", "parents": [], "payload": {}} for i in range(4)}
        l1s = {f"1{i}" * 32: {"hash": f"1{i}" * 32, "layer": "L1_QUARANTINE", "parents": [f"0{i}" * 32], "payload": {}} for i in range(4)}
        l2s = {f"2{i}" * 32: {"hash": f"2{i}" * 32, "layer": "L2_SYNOPSIS", "parents": [f"1{i}" * 32], "payload": {}} for i in range(4)}
        l2_keys = sorted(l2s.keys())
        nodes = {
            **l0s,
            **l1s,
            **l2s,
            "a" * 64: {"hash": "a" * 64, "layer": "L3_COMPOSITE", "parents": l2_keys + ["b" * 64], "supersedes_root": "b" * 64, "payload": {"pass_index": 2}},
            "b" * 64: {"hash": "b" * 64, "layer": "L3_COMPOSITE", "parents": l2_keys + ["a" * 64], "supersedes_root": "a" * 64, "payload": {"pass_index": 1}},
        }
        with self.assertRaises(dag.EchoDagError) as ctx:
            dag.EchoLedger._verify_acyclic_map(nodes)
        self.assertIn(ctx.exception.code, {"CYCLE_DETECTED", "NON_MONOTONIC_PASS"})

    def test_lane_registry_loads_all_10_default_lanes(self) -> None:
        lanes = dag.load_lanes()
        self.assertGreaterEqual(len(lanes), 10)
        self.assertIn("lane-01-git-repos", lanes)
        self.assertIn("lane-08-security-audits", lanes)

    def test_ingest_exemplar_from_file_and_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = dag.EchoLedger(tmp_path / "state")
            sample = tmp_path / "method.md"
            sample.write_text("Bounded crawl with robots.txt checks.\r\n", encoding="utf-8")

            node_file = dag.ingest_exemplar(
                ledger,
                lane_id="lane-05-registries",
                uri="https://github.com/example/repo/blob/abc/SKILL.md",
                content_file=sample,
                modality="web-extraction",
                revision_pin="deadbeef12345678",
                license_name="MIT",
                invariants=["robots.txt"],
            )
            self.assertEqual(node_file["layer"], "L0_EXEMPLAR")
            self.assertEqual(node_file["payload"]["content"], "Bounded crawl with robots.txt checks.\n")

            node_inline = dag.ingest_exemplar(
                ledger,
                lane_id="lane-06-technical-media",
                uri="https://docs.example.com/spec",
                content="Inline deterministic spec.\n",
                modality="web-extraction",
                title="inline-spec",
            )
            self.assertEqual(node_inline["payload"]["title"], "inline-spec")
            self.assertEqual(ledger.verify_integrity()["node_count"], 2)

    def test_wsl_unc_path_detection_and_non_posix_write_guard(self) -> None:
        unc_dollar = _build_wsl_unc("wsl$", r"Ubuntu\home\example\.local\state\echo-dag")
        unc_localhost = _build_wsl_unc("wsl.localhost", r"Ubuntu\home\example\.local\state\echo-dag")
        fwd_dollar = "/" * 2 + "wsl$" + "/Ubuntu/home/example/.local/state/echo-dag"
        ext_unc = "\\" * 2 + "?\\UNC\\" + "wsl$" + r"\Ubuntu\home\example\.local\state\echo-dag"

        self.assertTrue(dag._is_wsl_unc_path(unc_dollar))
        self.assertTrue(dag._is_wsl_unc_path(unc_localhost))
        self.assertTrue(dag._is_wsl_unc_path(fwd_dollar))
        self.assertTrue(dag._is_wsl_unc_path(ext_unc))
        self.assertFalse(dag._is_wsl_unc_path(r"C:\Temp\echo-dag-state"))
        self.assertFalse(dag._is_wsl_unc_path("/home/example/.local/state/echo-dag"))

        with mock.patch.object(dag, "_is_posix_host", return_value=False):
            with self.assertRaises(dag.EchoDagError) as ctx1:
                dag.EchoLedger(unc_dollar).ensure_dirs()
            self.assertEqual(ctx1.exception.code, "WSL_UNC_WRITE_BLOCKED")

            with self.assertRaises(dag.EchoDagError) as ctx2:
                dag.EchoLedger(unc_localhost).ensure_dirs()
            self.assertEqual(ctx2.exception.code, "WSL_UNC_WRITE_BLOCKED")

            with self.assertRaises(dag.EchoDagError) as ctx3:
                dag._atomic_write_text(Path(unc_dollar + r"\dag.json"), "{}")
            self.assertEqual(ctx3.exception.code, "WSL_UNC_WRITE_BLOCKED")

        with mock.patch.object(dag, "_is_posix_host", return_value=True):
            dag._assert_writable_state_path(Path(unc_dollar))

    def test_wsl_unc_guard_checks_resolved_and_relative_destinations(self) -> None:
        unc_dollar = _build_wsl_unc("wsl$", r"Ubuntu\home\example\.local\state\echo-dag")
        ext_unc = "\\" * 2 + "?\\UNC\\" + "wsl$" + r"\Ubuntu\home\example\.local\state\echo-dag"

        with mock.patch.object(dag, "_is_posix_host", return_value=False):
            with mock.patch.object(dag.os.path, "abspath", return_value=unc_dollar):
                with self.assertRaises(dag.EchoDagError) as ctx1:
                    dag._assert_writable_state_path(Path("echo-dag"))
                self.assertEqual(ctx1.exception.code, "WSL_UNC_WRITE_BLOCKED")

            with mock.patch.object(Path, "resolve", return_value=Path(ext_unc)):
                with self.assertRaises(dag.EchoDagError) as ctx2:
                    dag._assert_writable_state_path(Path("symlink-to-wsl"))
                self.assertEqual(ctx2.exception.code, "WSL_UNC_WRITE_BLOCKED")

    def test_batch_flush_failure_invalidates_cache_and_allows_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            ledger = dag.EchoLedger(state)
            with mock.patch.object(ledger, "ensure_dirs", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    with ledger.batch():
                        n0 = ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/retry", "content": "r"})
            # Unpersisted node must not remain visible in cache
            self.assertEqual(ledger.load_nodes(), {})
            # Retrying the same addition writes both events.jsonl and dag.json cleanly
            n0_retry = ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/retry", "content": "r"})
            self.assertEqual(n0["hash"], n0_retry["hash"])
            integrity = ledger.verify_integrity()
            self.assertEqual(integrity["status"], "PASS")
            self.assertEqual(integrity["node_count"], 1)

            # Direct _flush_batch retry after open failure also preserves pending records
            with mock.patch.object(Path, "open", side_effect=OSError("read-only")):
                with self.assertRaises(OSError):
                    with ledger.batch():
                        n1 = ledger.add_node(
                            "L1_QUARANTINE",
                            {"verdict": "PASS", "predicate_q": 1},
                            parents=[n0["hash"]],
                        )
            self.assertEqual(set(ledger.load_nodes().keys()), {n0["hash"]})
            ledger._flush_batch()
            integrity2 = ledger.verify_integrity()
            self.assertEqual(integrity2["status"], "PASS")
            self.assertEqual(integrity2["node_count"], 2)
            self.assertIn(n1["hash"], ledger.load_nodes())

    def test_cached_records_isolated_from_caller_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = dag.EchoLedger(Path(tmp))
            caller_payload = {"uri": "https://example.com/iso", "content": "original", "meta": {"tag": "v1"}}
            ret = ledger.add_node("L0_EXEMPLAR", caller_payload)
            caller_payload["content"] = "mutated-caller"
            caller_payload["meta"]["tag"] = "mutated-nested"
            ret["payload"]["content"] = "mutated-return"
            ledger.get_node(ret["hash"])["payload"]["content"] = "mutated-get"
            ledger.load_nodes()[ret["hash"]]["payload"]["content"] = "mutated-load"
            ledger.list_nodes()[0]["payload"]["content"] = "mutated-list"

            ledger.add_node(
                "L1_QUARANTINE",
                {"verdict": "PASS", "predicate_q": 1},
                parents=[ret["hash"]],
            )
            integrity = ledger.verify_integrity()
            self.assertEqual(integrity["status"], "PASS")
            stored = ledger.get_node(ret["hash"])
            self.assertEqual(stored["payload"]["content"], "original")
            self.assertEqual(stored["payload"]["meta"]["tag"], "v1")

    def test_batch_reconciles_intervening_writer_without_snapshot_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            ledger_a = dag.EchoLedger(state)
            ledger_b = dag.EchoLedger(state)

            n0 = ledger_a.add_node("L0_EXEMPLAR", {"uri": "https://example.com/shared", "content": "root"})
            with ledger_a.batch():
                na = ledger_a.add_node(
                    "L1_QUARANTINE",
                    {"verdict": "PASS", "predicate_q": 1, "writer": "A"},
                    parents=[n0["hash"]],
                )
                nb = ledger_b.add_node(
                    "L0_EXEMPLAR",
                    {"uri": "https://example.com/concurrent", "content": "writer-b"},
                )

            integrity = ledger_a.verify_integrity()
            self.assertEqual(integrity["status"], "PASS")
            self.assertEqual(integrity["node_count"], 3)
            self.assertEqual(set(ledger_a.load_nodes().keys()), {n0["hash"], na["hash"], nb["hash"]})

    def test_batch_snapshot_failure_retry_repairs_dag_without_duplicate_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = dag.EchoLedger(Path(tmp))
            n0 = ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/snap-root", "content": "root"})

            with mock.patch.object(dag, "_atomic_write_text", side_effect=OSError("snapshot disk full")):
                with self.assertRaises(OSError):
                    with ledger.batch():
                        n1 = ledger.add_node(
                            "L1_QUARANTINE",
                            {"verdict": "PASS", "predicate_q": 1},
                            parents=[n0["hash"]],
                        )

            with self.assertRaises(dag.EchoDagError) as drift_ctx:
                ledger.verify_integrity()
            self.assertEqual(drift_ctx.exception.code, "DAG_SNAPSHOT_DRIFT")

            ledger._flush_batch()
            integrity = ledger.verify_integrity()
            self.assertEqual(integrity["status"], "PASS")
            self.assertEqual(integrity["node_count"], 2)
            self.assertEqual(set(ledger.load_nodes().keys()), {n0["hash"], n1["hash"]})
            event_lines = [
                line
                for line in ledger.events_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(event_lines), 2)

    def test_canonical_json_and_ledger_reject_nan_and_infinity(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(dag.EchoDagError) as ctx:
                dag.canonical_json({"v": bad})
            self.assertEqual(ctx.exception.code, "NON_FINITE_NUMBER")

        with tempfile.TemporaryDirectory() as tmp:
            ledger = dag.EchoLedger(Path(tmp))
            with self.assertRaises(dag.EchoDagError) as ctx_add:
                ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/nan", "score": float("nan")})
            self.assertEqual(ctx_add.exception.code, "NON_FINITE_NUMBER")

            # Non-finite JSON constants tampered on disk must fail closed when loading
            ledger.ensure_dirs()
            ledger.events_path.write_text(
                '{"hash": "' + ("a" * 64) + '", "layer": "L0_EXEMPLAR", "parents": [], "payload": {"x": NaN}}\n',
                encoding="utf-8",
            )
            with self.assertRaises(dag.EchoDagError) as ctx_load:
                ledger.load_nodes()
            self.assertEqual(ctx_load.exception.code, "NON_FINITE_NUMBER")

    def test_merkle_hash_rejects_delimiters_and_verify_enforces_strict_schema(self) -> None:
        with self.assertRaises(dag.EchoDagError):
            dag.hash_node("L1_QUARANTINE", {}, ["aaa,bbb"])
        with self.assertRaises(dag.EchoDagError):
            dag.hash_node("L1_QUARANTINE", {}, ["aaa\x00bbb"])
        with self.assertRaises(dag.EchoDagError):
            dag.hash_node("L3_COMPOSITE", {}, ["a" * 64], supersedes_root="x,y")
        with self.assertRaises(dag.EchoDagError):
            dag.hash_node("L3_COMPOSITE", {}, ["a" * 64], supersedes_root="x\x00y")
        with self.assertRaises(dag.EchoDagError):
            dag.hash_composite_root("web-extraction", 1, {}, {}, ["a,b"], {})
        with self.assertRaises(dag.EchoDagError):
            dag.hash_composite_root("web-extraction", 1, {}, {}, ["a\x00b"], {})
        with self.assertRaises(dag.EchoDagError):
            dag.hash_composite_root("web-extraction", True, {}, {}, ["a" * 64], {})  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            ledger = dag.EchoLedger(Path(tmp))
            n0 = ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/a", "content": "a"})
            n1 = ledger.add_node("L1_QUARANTINE", {"verdict": "PASS", "predicate_q": 1}, parents=[n0["hash"]])

            # 1) Extra top-level key injected identically into events.jsonl and dag.json rejected
            nodes = ledger.load_nodes()
            tampered_extra = json.loads(json.dumps(nodes))
            tampered_extra[n0["hash"]]["rogue_key"] = "smuggled"
            ledger.events_path.write_text(
                "\n".join(json.dumps(rec, sort_keys=True) for rec in tampered_extra.values()) + "\n",
                encoding="utf-8",
            )
            ledger._write_snapshot(tampered_extra)
            with self.assertRaises(dag.EchoDagError) as ctx_extra:
                ledger.verify_integrity()
            self.assertEqual(ctx_extra.exception.code, "CORRUPT_NODE")

            # 2) Duplicate parents list rejected even though hash_node deduplicates parents
            tampered_dup = json.loads(json.dumps(nodes))
            tampered_dup[n1["hash"]]["parents"] = [n0["hash"], n0["hash"]]
            ledger.events_path.write_text(
                "\n".join(json.dumps(rec, sort_keys=True) for rec in tampered_dup.values()) + "\n",
                encoding="utf-8",
            )
            ledger._write_snapshot(tampered_dup)
            with self.assertRaises(dag.EchoDagError) as ctx_dup:
                ledger.verify_integrity()
            self.assertEqual(ctx_dup.exception.code, "CORRUPT_NODE")

    def test_strip_invisible_covers_cf_variation_selectors_and_fillers(self) -> None:
        obfuscated = (
            "ig\u061cn\ufe0fo\U000e0100r\u034fe\u115f \u1160a\u17b4l\u17b5l\u3164 \uffa0t\U000e0041est"
        )
        self.assertEqual(dag.strip_invisible(obfuscated), "ignore all test")

    def test_parse_top_level_frontmatter_handles_multiline_continuations(self) -> None:
        plain_cont = (
            "---\n"
            "name: echo-web-extraction\n"
            "description: Short first line\n"
            "  continued with extra text making it longer than sixty characters total\n"
            "metadata:\n"
            "  description: ignored nested description\n"
            "---\n# Body\n"
        )
        fm = dag.parse_top_level_frontmatter(plain_cont)
        self.assertEqual(fm["name"], "echo-web-extraction")
        self.assertEqual(
            fm["description"],
            "Short first line continued with extra text making it longer than sixty characters total",
        )
        self.assertGreater(len(fm["description"]), 60)

        quoted_cont = (
            "---\n"
            "name: \"echo-web-extraction\"\n"
            "description: \"Quoted first\n"
            "  and second line\"\n"
            "---\n"
        )
        fm_q = dag.parse_top_level_frontmatter(quoted_cont)
        self.assertEqual(fm_q["description"], "Quoted first and second line")

        block_plus = "---\nname: echo-web-extraction\ndescription: >+\n  line one\n  line two\n---\n"
        self.assertEqual(dag.parse_top_level_frontmatter(block_plus)["description"], "line one line two")

    def test_unified_lock_fsync_bounded_lanes_and_stats_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            ledger = dag.EchoLedger(state_dir)

            with mock.patch.object(dag.os, "fsync", wraps=os.fsync) as mock_fsync:
                ledger.add_node("L0_EXEMPLAR", {"uri": "https://example.com/1", "content": "one"})
                self.assertGreaterEqual(mock_fsync.call_count, 2)

            self.assertTrue((state_dir / ".echo.lock").exists())
            self.assertFalse((state_dir / ".echo_dag.lock").exists())

            # stats CLI uses read-only iteration without deep-copying nodes
            out = io.StringIO()
            with (
                contextlib.redirect_stdout(out),
                mock.patch.object(dag.copy, "deepcopy", side_effect=AssertionError("unexpected deepcopy")),
            ):
                rc = dag.main(["--state-dir", str(state_dir), "stats"])
            self.assertEqual(rc, 0)
            stats_doc = json.loads(out.getvalue())
            self.assertEqual(stats_doc["node_count"], 1)
            self.assertEqual(stats_doc["layers"]["L0_EXEMPLAR"], 1)

            # load_lanes enforces MAX_EXEMPLAR_BYTES cap
            huge_lanes = tmp_path / "huge-lanes.json"
            huge_lanes.write_bytes(b'{"lanes":[]}' + b" " * 64)
            with mock.patch.object(dag, "MAX_EXEMPLAR_BYTES", 32):
                with self.assertRaises(dag.EchoDagError) as ctx_big:
                    dag.load_lanes(huge_lanes)
            self.assertEqual(ctx_big.exception.code, "FILE_TOO_LARGE")


if __name__ == "__main__":
    unittest.main()
