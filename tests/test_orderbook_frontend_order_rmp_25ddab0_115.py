#!/usr/bin/env python3
"""Regression tests for RE-006 #3915 orderbook FrontendOrder 0x25ddab0."""
from __future__ import annotations

import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PKG = REPO / "research" / "work-items" / "RE-006-i3915-orderbook-frontend-order-rmp-25ddab0"
SHARD = REPO / "research/byte-windows/orderbook-frontend-order-rmp-25ddab0-115.json"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestOrderbookFrontendOrderRmp25ddab0(unittest.TestCase):
    def test_manifest_complete_and_valid(self):
        manifest = PKG / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text(encoding="utf-8").splitlines() if l.strip()]
        listed = {}
        for line in lines:
            digest, rel = line.split("  ", 1)
            p = PKG / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, f"SHA mismatch: {rel}")
            listed[rel] = digest
        actual = {p.relative_to(PKG).as_posix() for p in PKG.rglob("*") if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts}
        self.assertEqual(set(listed.keys()), actual)

    def test_verify_check_and_self_test(self):
        mod = _load("verify_25ddab0", PKG / "verify.py")
        stats = mod.check_committed(rebuild=False)
        self.assertEqual(stats["length"], 1142)
        self.assertEqual(stats["non_relocation_diffs"], 0)
        self.assertEqual(stats["relocation_count"], 43)
        self.assertTrue(stats["relocation_qualified"])
        rejected = mod.run_self_test()
        self.assertGreaterEqual(rejected, 45)

    def test_register_check(self):
        mod = _load("register_25ddab0", PKG / "register.py")
        mod.check_all()

    def test_committed_evidence_text(self):
        sys.path.insert(0, str(REPO / "tests"))
        import test_committed_evidence_text as tcet
        targets = [
            PKG / "records.json",
            PKG / "README.md",
            PKG / "offline.log",
            SHARD,
        ]
        for p in targets:
            _, fault = tcet.examine(p)
            self.assertIsNone(fault, f"Evidence text fault in {p}: {fault}")


if __name__ == "__main__":
    unittest.main()
