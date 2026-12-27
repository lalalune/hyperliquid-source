"""Offline verification and negative controls for RE-007-node115-dex-registry-table-data-identity (issue #3920)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-dex-registry-table-data-identity"


def _load_verify():
    spec = importlib.util.spec_from_file_location("dexreg_table_data_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DexRegistryTableDataIdentity115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_verify()
        self.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.ro_bin = (PACKET / "ours-rodata.bin").read_bytes()
        self.relro_bin = (PACKET / "ours-relro-raw.bin").read_bytes()

    def test_manifest_and_zero_registry_deps(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'offline.log', 'ours-relro-raw.bin', 'ours-rodata.bin', 'records.json', 'verify.py'])
        lines = [
            l.strip()
            for l in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if l.strip()
        ]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), want, rel)
        lock_txt = (PACKET / "harness" / "Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", lock_txt)

    def test_table_data_identity_and_negative_controls(self):
        node = self.mod.Image(ROOT / "artifacts" / "node" / "115" / "hl-node")
        sm = self.mod.verify_committed(self.doc, self.ro_bin, self.relro_bin, node)
        self.assertEqual(sm["rodata_tables"], 2)
        self.assertEqual(sm["rodata_bytes"], 44)
        self.assertEqual(sm["relro_types"], 13)
        self.assertEqual(sm["relro_node_copies"], 36)
        self.assertEqual(sm["relro_node_copy_bytes"], 3392)
        self.assertEqual(sm["location_records"], 4)
        self.assertEqual(sm["total_node_data_bytes"], 3532)
        rejected = self.mod.run_negative_controls(self.doc, self.ro_bin, self.relro_bin, node)
        self.assertEqual(rejected, 6)


if __name__ == "__main__":
    unittest.main()
