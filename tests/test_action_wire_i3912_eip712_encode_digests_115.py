#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-eip712-encode-digests (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-eip712-encode-digests"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912Eip712EncodeDigests115(unittest.TestCase):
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
        self.assertIn("PASS: 40/40 encode_eip712 FDEs relocation-qualified (34984 B total, 31624/31624 non-reloc B, "
                      "840 relocations bound)", proc.stdout)
        self.assertIn("already registered elsewhere: 20 FDEs; new: 20 FDEs, 17584 B", proc.stdout)
        self.assertIn("controls: 40/40 single-byte mutations rejected, 40/40 shifted relocation maps rejected", proc.stdout)

    def test_records(self) -> None:
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(len(doc["records"]), 40)
        for r in doc["records"]:
            kinds = [x["binding_kind"] for x in r["resolved_relocations"]]
            self.assertEqual(kinds.count("struct_hash_call"), 1)
            self.assertEqual(bool(r["already_registered"]), r["length"] == 870)

    def test_offline_log_records_controls(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        self.assertIn("control driver-hex-print: encode_eip712 0/40 relocation-qualified", log)
        self.assertEqual(log.count("40/40 encode_eip712 digests equal the independent Python EIP-712 values"), 2)

    def test_registry(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
        ids = {r["id"] for r in json.loads((PACKET / "records.json").read_bytes())["records"] if not r["already_registered"]}
        hits = [w for w in reg["windows"] if w["id"] in ids]
        if not hits:
            self.skipTest("windows not registered in this checkout")
        self.assertEqual(len(hits), 20)
        self.assertEqual(sum(w["end"] - w["start"] for w in hits), 17584)
        for rel in ("records.json", "rebuilt.bin"):
            key = str((PACKET / rel).relative_to(ROOT))
            self.assertEqual(reg["evidence_sha256"][key], hashlib.sha256((PACKET / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
