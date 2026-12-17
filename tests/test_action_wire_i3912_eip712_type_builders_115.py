#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-eip712-type-builders (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-eip712-type-builders"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912Eip712TypeBuilders115(unittest.TestCase):
    def test_manifest(self) -> None:
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_verify_self_test(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--self-test"], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: 40/40 FDEs relocation-qualified (37952 B total, 33280/33280 non-reloc B, 1168 relocations bound)",
                      proc.stdout)
        self.assertIn("cross-check: 40/40 field lists equal", proc.stdout)
        self.assertIn("controls: 40/40 single-byte mutations rejected, 40/40 shifted relocation maps rejected", proc.stdout)

    def test_records(self) -> None:
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "action-wire")
        self.assertEqual(len(doc["records"]), 40)
        by_start = {r["start"]: r for r in doc["records"]}
        self.assertEqual(by_start[0x43D5840]["encode_type"],
                         "HyperliquidTransaction:CDeposit(string hyperliquidChain,uint64 wei,uint64 nonce)")
        self.assertIn("bytes32 id,string choice", by_start[0x43D2680]["encode_type"])
        kinds = {x["binding_kind"] for r in doc["records"] for x in r["resolved_relocations"]}
        self.assertEqual(kinds, {"got_relative", "fde_call", "plt_call", "key_literal", "format_template",
                                 "format_argument_str", "chain_literal"})

    def test_offline_log_records_controls(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        self.assertIn("control pub-key-helper: 0/40 relocation-qualified", log)
        self.assertIn("control gov-vote-id-uint64: 38/40 relocation-qualified", log)
        self.assertIn("control system-allocator: 0/40 relocation-qualified", log)
        self.assertIn("1: 40/40 relocation-qualified", log)

    def test_registry(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
        hits = [w for w in reg["windows"] if w["id"].startswith("node115-fp-i3912-eip712-type-builder-")]
        if not hits:
            self.skipTest("windows not registered in this checkout")
        self.assertEqual(len(hits), 40)
        self.assertEqual(sum(w["end"] - w["start"] for w in hits), 37952)
        for rel in ("records.json", "rebuilt.bin"):
            key = str((PACKET / rel).relative_to(ROOT))
            self.assertEqual(reg["evidence_sha256"][key], hashlib.sha256((PACKET / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
