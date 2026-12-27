#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-tagged-arm-reassess-fees (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-tagged-arm-reassess-fees"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_ID = "node115-fp-i3912-tagged-arm-reassess-fees-46d72c0"


class TestActionWireI3912TaggedArmReassessFees115(unittest.TestCase):
    def test_manifest(self) -> None:
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip('*') for ln in lines if ln.strip()}, {'README.md', 'build.sh', 'controls.py', 'driver.rs', 'offline.log', 'rebuilt.bin', 'records.json', 'verify.py'})
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_verify_self_test_and_records(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--self-test"], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: 1/1 FDEs relocation-qualified (201 B total, 185/185 non-reloc B, 4 relocations", proc.stdout)
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "action-wire")
        (rec,) = doc["records"]
        self.assertEqual((rec["start"], rec["end"]), (0x46D72C0, 0x46D7389))
        self.assertEqual([c["literal_ascii"] for c in rec["caller_literals"]],
                         ["Action", "ReassessFees", "type", "reassessFees"])
        self.assertEqual(rec["caller_sites"], [{"site_va": "0x36b2726", "target_va": "0x46d72c0"}])

    def test_offline_log_records_controls(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS: 1/1 FDEs relocation-qualified", log)
        self.assertEqual(log.count("198 B vs 201 B: differs"), 2)
        self.assertIn("201 B vs 201 B: relocation-qualified", log)

    def test_registry(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
        hits = [w for w in reg["windows"] if w["id"] == WINDOW_ID]
        if not hits:
            self.skipTest("window not registered in this checkout")
        (w,) = hits
        self.assertEqual((w["start"], w["end"], w["component"]), (0x46D72C0, 0x46D7389, "action-wire"))
        for rel in ("records.json", "rebuilt.bin"):
            key = str((PACKET / rel).relative_to(ROOT))
            self.assertEqual(reg["evidence_sha256"][key], hashlib.sha256((PACKET / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
