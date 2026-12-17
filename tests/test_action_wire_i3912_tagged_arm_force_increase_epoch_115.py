#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-tagged-arm-force-increase-epoch (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-tagged-arm-force-increase-epoch"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912TaggedArmForceIncreaseEpoch115(unittest.TestCase):
    def test_manifest(self) -> None:
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_verify_self_test(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--self-test"], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('PASS: ForceIncreaseEpochAction::serialize 0x421c3c0 relocation-qualified (485 B, 429/429 non-reloc '
                      "B, 14 relocations, literals ['newActiveEpoch', 'nonce', 'validatorsAndSignatures']); 429/429 non-relocation byte flips rejected",
                      proc.stdout)

    def test_records(self) -> None:
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        (r,) = doc["records"]
        self.assertEqual((r["start"], r["end"]), (0x421C3C0, 0x421C5A5))
        self.assertTrue(r["arm_calls"])

    def test_offline_log_records_controls(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        for name, n in (("collection-btreemap", 485), ("epoch-nonce-bare-u64", 516)):
            self.assertIn("control %s: ForceIncreaseEpochAction::serialize 0x421c3c0: rebuilt %d B vs target 485 B, "
                          "relocation_qualified=False" % (name, n), log)

    def test_registry(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
        ids = {r["id"] for r in json.loads((PACKET / "records.json").read_bytes())["records"]}
        hits = [w for w in reg["windows"] if w["id"] in ids]
        if not hits:
            self.skipTest("windows not registered in this checkout")
        self.assertEqual(len(hits), 1)
        self.assertEqual(sum(w["end"] - w["start"] for w in hits), 485)
        for rel in ("records.json", "rebuilt.bin"):
            key = str((PACKET / rel).relative_to(ROOT))
            self.assertEqual(reg["evidence_sha256"][key], hashlib.sha256((PACKET / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
