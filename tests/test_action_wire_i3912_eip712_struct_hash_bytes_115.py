#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-eip712-struct-hash-bytes (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-eip712-struct-hash-bytes"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912Eip712StructHashBytes115(unittest.TestCase):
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
        self.assertIn("PASS: 2/2 struct-hash FDEs relocation-qualified (5710 B total, 5110/5110 non-reloc B, "
                      "150 relocations bound)", proc.stdout)
        self.assertIn("all struct hashes matching in this build: 40/40; unmatched: 0", proc.stdout)
        self.assertIn("controls: 2/2 single-byte mutations rejected, 2/2 shifted relocation maps rejected", proc.stdout)

    def test_records(self) -> None:
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        by_start = dict((r["start"], r) for r in doc["records"])
        self.assertEqual(sorted(by_start), [0x4428520, 0x44396B0])
        self.assertEqual(by_start[0x4428520]["builder"], "0x44290c0")
        self.assertEqual(by_start[0x44396B0]["builder"], "0x443a170")
        for r in doc["records"]:
            kinds = [x["binding_kind"] for x in r["resolved_relocations"]]
            self.assertEqual(kinds.count("type_hash_call"), 1)
            self.assertEqual(kinds.count("chain_name_table"), 1)

    def test_offline_log_records_controls(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        for name in ("statement-temporary", "scoped-let-clone", "block-in-token"):
            self.assertIn("control %s: type_hash 40/40, struct_hash 38/40 relocation-qualified" % name, log)
        self.assertEqual(log.count("40/40 printed struct hashes equal the EIP-712 encodeData hash"), 2)

    def test_registry(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
        ids = {r["id"] for r in json.loads((PACKET / "records.json").read_bytes())["records"]}
        hits = [w for w in reg["windows"] if w["id"] in ids]
        if not hits:
            self.skipTest("windows not registered in this checkout")
        self.assertEqual(len(hits), 2)
        self.assertEqual(sum(w["end"] - w["start"] for w in hits), 5710)
        for rel in ("records.json", "rebuilt.bin"):
            key = str((PACKET / rel).relative_to(ROOT))
            self.assertEqual(reg["evidence_sha256"][key], hashlib.sha256((PACKET / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
