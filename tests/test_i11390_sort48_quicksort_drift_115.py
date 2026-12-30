"""Tests for RE-002-i11390-sort48-quicksort-drift (node #115, issue #11390)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11390-sort48-quicksort-drift"
TARGET_ELF = ROOT / "artifacts/node/115/hl-node"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "_i11390_sort48_quicksort_drift_verify",
        PKT / "verify.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestI11390Sort48QuicksortDrift115(unittest.TestCase):
    def test_registry_and_manifest_integrity(self) -> None:
        mod = _load_verifier()
        doc = mod.verify_registry()
        self.assertEqual(doc["total_bytes"], 4676)
        self.assertEqual(len(doc["records"]), 2)
        manifest = (PKT / "MANIFEST.sha256").read_text().strip().splitlines()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11390-sort48-quicksort-drift/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'src/lib.rs', 'src/main.rs', 'verify.py'])
        self.assertGreaterEqual(len(manifest), 6)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"MANIFEST mismatch for {rel}")

    def test_verify_against_node115_and_controls(self) -> None:
        if not TARGET_ELF.exists():
            self.skipTest("artifacts/node/115/hl-node not present")
        mod = _load_verifier()
        summary = mod.verify_against_target()
        self.assertEqual(summary["windows"], 2)
        self.assertEqual(summary["total_bytes"], 4676)
        self.assertEqual(summary["raw_equal_bytes"], 4567)
        self.assertEqual(summary["non_relocation_equal_bytes"], 4564)
        self.assertEqual(summary["non_reloc_diffs"], 0)
        self.assertEqual(summary["relocations"], 28)
        self.assertEqual(summary["controls_rejected"], 6)


if __name__ == "__main__":
    unittest.main()
