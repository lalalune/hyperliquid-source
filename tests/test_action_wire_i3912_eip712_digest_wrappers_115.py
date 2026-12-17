#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-eip712-digest-wrappers (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-eip712-digest-wrappers"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912Eip712DigestWrappers115(unittest.TestCase):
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
        self.assertIn("PASS: 20/20 digest-wrapper FDEs relocation-qualified (11280 B total, 9520/9520 non-reloc B, "
                      "440 relocations bound)", proc.stdout)
        self.assertIn("controls: 20/20 single-byte mutations rejected, 20/20 shifted relocation maps rejected", proc.stdout)

    def test_records(self) -> None:
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(len(doc["records"]), 20)
        self.assertEqual(doc["summary"]["encode_eip712_matching_in_this_build"], 40)
        for r in doc["records"]:
            self.assertEqual(r["length"], 564)
            kinds = [x["binding_kind"] for x in r["resolved_relocations"]]
            self.assertEqual(kinds.count("encode_eip712_call"), 1)
            self.assertEqual(kinds.count("eip712_error_message"), 5)

    def test_offline_log_records_controls(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        self.assertIn("control no-reserve-device: digest wrappers 0/20 relocation-qualified; unmatched sizes [(564, 553)]", log)
        self.assertIn("control map-err-without-question-mark: digest wrappers 0/20 relocation-qualified; "
                      "unmatched sizes [(564, 483)]", log)
        self.assertEqual(log.count("the driver asserted 20/20 wrapper digests equal encode_eip712"), 2)

    def test_registry(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
        ids = {r["id"] for r in json.loads((PACKET / "records.json").read_bytes())["records"]}
        hits = [w for w in reg["windows"] if w["id"] in ids]
        if not hits:
            self.skipTest("windows not registered in this checkout")
        self.assertEqual(len(hits), 20)
        self.assertEqual(sum(w["end"] - w["start"] for w in hits), 11280)
        for rel in ("records.json", "rebuilt.bin"):
            key = str((PACKET / rel).relative_to(ROOT))
            self.assertEqual(reg["evidence_sha256"][key], hashlib.sha256((PACKET / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
