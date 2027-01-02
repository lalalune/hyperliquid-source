"""Tests for RE-009-node115-agy-storage-point-spawn (0x2b3ddb0, Tokio 1.53.1)."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "research/work-items/RE-009-node115-agy-storage-point-spawn"


def load_verify():
    spec = importlib.util.spec_from_file_location("verify_storage_point_spawn", PKG / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAgyStoragePointSpawn115(unittest.TestCase):
    def test_committed_packet_and_controls(self) -> None:
        mod = load_verify()
        res = mod.verify(rebuild=False, write=False)
        cmp_res = res["comparison"]
        self.assertEqual(cmp_res["bytes"], 747)
        self.assertEqual(cmp_res["raw_equal_bytes"], 663)
        self.assertEqual(cmp_res["relocation_bytes"], 84)
        self.assertEqual(cmp_res["non_relocation_bytes"], 663)
        self.assertEqual(cmp_res["equal_non_relocation_bytes"], 663)
        self.assertTrue(cmp_res["relocation_qualified"])
        self.assertEqual(res["controls"]["fixed_byte_flips_rejected"], 663)
        self.assertTrue(res["controls"]["shifted_window_rejected"])
        self.assertTrue(res["controls"]["truncated_body_rejected"])

    def test_manifest_and_registry(self) -> None:
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=str(PKG), check=True, stdout=subprocess.DEVNULL)
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn("research/byte-windows/agy-storage-point-spawn.json", bw["shards"])
        self.assertIn("research/work-items/RE-009-node115-agy-storage-point-spawn/bodies.bin", bw["evidence_sha256"])
        self.assertIn("research/work-items/RE-009-node115-agy-storage-point-spawn/records.json", bw["evidence_sha256"])


if __name__ == "__main__":
    unittest.main()
