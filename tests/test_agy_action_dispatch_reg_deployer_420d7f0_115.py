"""Unit tests for RE-010-node115-agy-action-dispatch-reg-deployer-420d7f0."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-agy-action-dispatch-reg-deployer-420d7f0"
SHARD = ROOT / "research/byte-windows/agy-action-dispatch-reg-deployer-420d7f0.json"


class TestActionDispatchRegDeployer420d7f0(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.exists())
        for line in manifest.read_text(encoding='utf-8').splitlines():
            line = line.strip()
            if not line:
                continue
            digest, fname = line.split()
            actual = hashlib.sha256((PKT / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {fname}")

    def test_verify_self_test(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS", r.stdout)

    def test_shard_schema_and_no_overlap(self) -> None:
        doc = json.loads(SHARD.read_text(encoding='utf-8'))
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(len(doc["windows"]), 1)
        w = doc["windows"][0]
        self.assertEqual(w["start"], 0x420D7F0)
        self.assertEqual(w["end"], 0x420D9CB)
        self.assertIsNone(w["relocations"])
        # Verify 0 overlap with live byte-windows.json
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        for sp in bw["shards"]:
            if sp == SHARD.relative_to(ROOT).as_posix():
                continue
            sd = json.loads((ROOT / sp).read_text(encoding='utf-8'))
            for ow in sd.get("windows", []):
                if ow.get("section", ".text") != ".text":
                    continue
                self.assertFalse(
                    max(w["start"], ow["start"]) < min(w["end"], ow["end"]),
                    f"overlap with {ow['id']} in {sp}",
                )


if __name__ == "__main__":
    unittest.main()
