"""Unit tests for RE-002 #11364 Wave 6 dependency unwind closure Part 2 (W6-dep2)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w6-dep2-closure"
NODE = ROOT / "artifacts/node/115/hl-node"
EXPECTED_TOTAL = 209
EXPECTED_EQUAL = 175
EXPECTED_PADDING = 34


class TestUnwindSweepW6Dep2Closure115(unittest.TestCase):
    def test_manifest_sha256_complete(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        entries = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            digest, rel = line.split(None, 1)
            entries[rel] = digest
        actual = sorted(
            p.relative_to(PACKET).as_posix()
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        )
        self.assertEqual(sorted(entries.keys()), actual)
        for rel, want in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_and_results_tsv_parity(self):
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        rows = doc["records"]
        self.assertEqual(len(rows), EXPECTED_TOTAL)
        self.assertEqual(doc["equal"], EXPECTED_EQUAL)
        self.assertEqual(doc["padding"], EXPECTED_PADDING)
        self.assertEqual(doc["partition"], "dependency-only")
        for r in rows:
            self.assertIn(r["dependency"], ("rust-alloc", "rust-core", "rust-std", "vendored-crates"))
        tsv = (PACKET / "results.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(tsv[0], "start\tpacket\tresult\trecord\tsymbol")
        self.assertEqual(len(tsv) - 1, EXPECTED_TOTAL)

    def test_committed_evidence_text_zero_faults(self):
        spec = importlib.util.spec_from_file_location("tcet", ROOT / "tests/test_committed_evidence_text.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for name in ("README.md", "records.json", "results.tsv", "offline.log", "MANIFEST.sha256"):
            _, err = mod.examine(PACKET / name)
            self.assertIsNone(err, f"CommittedEvidenceText fault in {name}: {err}")

    @unittest.skipUnless(NODE.is_file() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_verify_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            proc = subprocess.run(
                [sys.executable, "-B", str(PACKET / "verify.py"), flag],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, f"verify.py {flag} failed:\n{proc.stdout}\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
