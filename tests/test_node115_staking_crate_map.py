"""Targeted tests for RE-008-node115-staking-crate-map and node115-staking."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research/work-items/RE-008-node115-staking-crate-map"
VERIFY_PY = PACKET_DIR / "verify.py"
RECORDS_JSON = PACKET_DIR / "records.json"
MANIFEST = PACKET_DIR / "MANIFEST.sha256"


def load_verify_module():
    spec = importlib.util.spec_from_file_location("re008_staking_crate_map_verify", VERIFY_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    with patch("sys.dont_write_bytecode", True):
        spec.loader.exec_module(mod)
    return mod


class TestNode115StakingCrateMap(unittest.TestCase):
    def test_protected_signer_native_and_source_decisions(self) -> None:
        subprocess.run([sys.executable, "-B", PACKET_DIR / "protected-signer/verify.py"], cwd=ROOT, check=True)
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
             ROOT / "src/node115-staking/Cargo.toml", "--test", "protected_signer"],
            cwd=ROOT, check=True,
        )

    def test_live_binary_verification_and_negative_controls(self) -> None:
        mod = load_verify_module()
        summary = mod.verify_all(generate=False)
        self.assertEqual(summary["source_files_mapped"], 4)
        self.assertEqual(summary["locations_mapped"], 12)
        self.assertGreaterEqual(summary["distinct_fdes_mapped"], 10)
        self.assertEqual(summary["core_functions_verified"], 5)
        self.assertEqual(summary["windows_verified"], 8)
        self.assertEqual(summary["rela_slots_verified"], 3)
        self.assertEqual(summary["facts_verified"], 10)
        self.assertEqual(summary["negative_controls_passed"], 6)

    def test_manifest_covers_all_packet_files(self) -> None:
        self.assertTrue(MANIFEST.exists())
        lines = [ln.strip() for ln in MANIFEST.read_text(encoding="utf-8").splitlines() if ln.strip()]
        listed = {}
        for line in lines:
            digest, name = line.split("  ", 1)
            listed[name] = digest
            actual = hashlib.sha256((PACKET_DIR / name).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"digest mismatch for {name}")
        self.assertEqual(set(listed.keys()), {"README.md", "records.json", "verify.py"})

    def test_rust_lifecycle_constants_match_records(self) -> None:
        records = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        paths = [f["path"] for f in records["inventory"]["files"]]
        self.assertIn("l1/src/c_staking/jailing.rs", paths)
        self.assertIn("l1/src/staking.rs", paths)
        vl_rs = (ROOT / "src/node115-staking/src/validator_lifecycle.rs").read_text(encoding="utf-8")
        self.assertIn("MAX_REGISTERED_VALIDATORS: usize = 1_000", vl_rs)
        self.assertIn("MAX_COMMISSION_BPS: u64 = 10_000", vl_rs)
        self.assertIn("MAX_COMMISSION_INCREASE_BPS: u64 = 100", vl_rs)

    def test_no_pycache_in_packet_dir(self) -> None:
        self.assertFalse((PACKET_DIR / "__pycache__").exists())



class Node115StakingCrateMapExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-008-node115-staking-crate-map', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _D(dict):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaisesRegex(ValueError, 'must be an exact Path'):
            tool.ElfImage('x')
        with self.assertRaisesRegex(ValueError, 'must be an exact dict'):
            tool._find_insn(_D({'name': 'w', 'insns': [{'va': '0x1'}]}), '0x1')
        with self.assertRaisesRegex(ValueError, 'must be exact text'):
            tool._find_insn({'name': 'w', 'insns': [{'va': '0x1'}]}, _S('0x1'))
        with self.assertRaisesRegex(ValueError, 'must be an exact dict'):
            tool.check_facts(_D())
        with self.assertRaisesRegex(ValueError, 'must be an exact object'):
            tool.disasm_window(1, True, 2)
        with self.assertRaisesRegex(ValueError, 'must be an exact bool'):
            tool.verify_all(1)
        self.assertEqual(tool._find_insn({'name': 'w', 'insns': [{'va': '0x1'}]}, '0x1'), {'va': '0x1'})



if __name__ == "__main__":
    unittest.main()
