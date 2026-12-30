#!/usr/bin/env python3
"""Regression tests for RE-001-i3917-bridge2-rmp-state-serialize (hl-node #115)."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-001-i3917-bridge2-rmp-state-serialize"
DELTA_PATH = ROOT / "work/i3917/delta-batch4-bridge2-rmp-state-serialize.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import verify_packets

sys.path.insert(0, str(PACKET_DIR))
import verify as b4_verify


class TestBridge2RmpStateSerialize115(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge2-rmp-state-serialize/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_rmp/Cargo.toml', 'harness/bin_rmp/src/main.rs', 'harness/hybrid_lib/Cargo.toml', 'harness/hybrid_lib/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 8)
        for expected_sha, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"SHA-256 mismatch for {rel}")
        for rs in (
            PACKET_DIR / "harness/hybrid_lib/src/lib.rs",
            PACKET_DIR / "harness/bin_rmp/src/main.rs",
        ):
            src = rs.read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)

    def test_committed_artifacts_and_negative_controls(self):
        target_bytes = (ROOT / b4_verify.TARGET_REL).read_bytes()
        doc = json.loads((PACKET_DIR / "records.json").read_text())
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        b4_verify.verify_records(target_bytes, doc, bodies)
        rej = b4_verify.run_negative_controls(target_bytes, doc, bodies)
        self.assertEqual(rej, 23)
        s = doc["summary"]
        self.assertEqual(s["windows"], 20)
        self.assertEqual(s["total_bytes"], 5518)
        self.assertEqual(s["first_party_windows"], 3)
        self.assertEqual(s["first_party_bytes"], 3230)
        self.assertEqual(s["vendored_windows"], 17)
        self.assertEqual(s["vendored_bytes"], 2288)
        self.assertEqual(s["equal_non_relocation_bytes"], s["non_relocation_bytes"])

    def test_staged_byte_coverage_or_merged(self):
        bw_path = ROOT / "research/byte-windows.json"
        bw = byte_progress.load_registry(ROOT)
        comps = json.loads((ROOT / "research/components.json").read_text())["components"]
        existing_ids = {w["id"] for w in bw["windows"]}
        doc = json.loads((PACKET_DIR / "records.json").read_text())
        rec_ids = {r["id"] for r in doc["records"]}

        if rec_ids.issubset(existing_ids):
            cov = byte_progress.load_coverage(ROOT, bw_path, comps)
            self.assertGreater(len(cov["windows"]), 0)
            self.assertGreaterEqual(cov["components"]["bridge"]["windows"], 140)
            return

        # Pre-merge: generate delta via verify.write_delta in temp dir and stage over byte-windows.json
        import tempfile
        work_dir = ROOT / "work/i3917"
        work_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_dir) as tmpd:
            delta_file = Path(tmpd) / "delta.json"
            subprocess.run(
                [sys.executable, str(PACKET_DIR / "verify.py"), "--write-delta", str(delta_file)],
                cwd=str(ROOT),
                check=True,
                capture_output=True,
                text=True,
            )
            delta = json.loads(delta_file.read_text())
            self.assertEqual({w["id"] for w in delta["windows"]}, rec_ids)
            staged = json.loads(json.dumps(bw))
            staged.setdefault("evidence_sha256", {}).update(delta["evidence_sha256"])
            new_spans = [(w.get("target", "node115"), w["start"], w["end"]) for w in delta["windows"]]
            kept = [
                w for w in staged["windows"]
                if not any(w.get("target", "node115") == nt and w["start"] < ne and ns < w["end"] for nt, ns, ne in new_spans)
            ]
            replaced = len(staged["windows"]) - len(kept)
            staged["windows"] = kept + delta["windows"]
            sp = Path(tmpd) / "staged-b4-byte-windows.json"
            sp.write_text(json.dumps(staged))
            cov = byte_progress.load_coverage(ROOT, sp, comps)
        self.assertEqual(
            len(cov["windows"]) + len(cov.get("extent_mismatches", [])),
            len(bw["windows"]) - replaced + 20,
        )
        self.assertTrue(rec_ids.issubset({w["id"] for w in cov["windows"]}))
        self.assertGreaterEqual(cov["components"]["bridge"]["windows"], 140)


if __name__ == "__main__":
    unittest.main()
