"""Tests for RE-001-i3922-fees-referral-pretty-ser (Refs 3922)."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-i3922-fees-referral-pretty-ser"
DEPENDENCY_STARTS = set()


class TestFeesReferralPrettySer115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3922-fees-referral-pretty-ser/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertGreaterEqual(len(rows), 9)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("PASS: 2/2 windows relocation-qualified, 1165 B, 1033 B raw-equal", res.stdout)
        self.assertIn("27 symbols to 27 destinations one-to-one", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)

    def test_registry_entries(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-fees.json").read_text())
        prefix = "research/work-items/" + PACKET.name
        by_start = {}
        for w in shard["windows"]:
            cur = w
            while cur:
                if cur.get("source", {}).get("path", "").startswith(prefix):
                    by_start[w["start"]] = (w, cur)
                    break
                cur = cur.get("prior_candidate")
        self.assertEqual(len(by_start), 2)
        for i, rec in enumerate(records):
            live, w = by_start[rec["start"]]
            self.assertEqual((live["end"], live["target_body_sha256"]), (rec["end"], rec["target_body_sha256"]))
            self.assertEqual((w["end"], w["source"]["offset"], w["source"]["length"]),
                             (rec["end"], rec["source_offset"], rec["length"]))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            self.assertEqual(w["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(w.get("dependency"), "vendored-crates" if rec["start"] in DEPENDENCY_STARTS else None)
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("bodies.bin", "records.json"):
            rel = "research/work-items/" + PACKET.name + "/" + name
            self.assertEqual(pins[rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
