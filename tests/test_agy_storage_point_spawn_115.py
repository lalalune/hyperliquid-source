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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-agy-storage-point-spawn/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/driver.rs', 'harness/replay.rs', 'harness/src/lib.rs', 'harness/vendor/errno-0.3.15/Cargo.toml', 'harness/vendor/errno-0.3.15/LICENSE-APACHE', 'harness/vendor/errno-0.3.15/LICENSE-MIT', 'harness/vendor/errno-0.3.15/src/hermit.rs', 'harness/vendor/errno-0.3.15/src/lib.rs', 'harness/vendor/errno-0.3.15/src/sys.rs', 'harness/vendor/errno-0.3.15/src/unix.rs', 'harness/vendor/errno-0.3.15/src/wasi.rs', 'harness/vendor/errno-0.3.15/src/windows.rs', 'harness/vendor/signal-hook-registry-1.4.9/Cargo.toml', 'harness/vendor/signal-hook-registry-1.4.9/LICENSE-APACHE', 'harness/vendor/signal-hook-registry-1.4.9/LICENSE-MIT', 'harness/vendor/signal-hook-registry-1.4.9/src/half_lock.rs', 'harness/vendor/signal-hook-registry-1.4.9/src/lib.rs', 'harness/vendor/signal-hook-registry-1.4.9/src/vec_map.rs', 'harness/vendor/windows-sys-0.61.2/Cargo.toml', 'harness/vendor/windows-sys-0.61.2/src/lib.rs', 'harness/worker.rs', 'records.json', 'verify.py'])
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=str(PKG), check=True, stdout=subprocess.DEVNULL)
        bw = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/agy-storage-point-spawn.json", bw["shards"])
        self.assertIn("research/work-items/RE-009-node115-agy-storage-point-spawn/bodies.bin", bw["evidence_sha256"])
        self.assertIn("research/work-items/RE-009-node115-agy-storage-point-spawn/records.json", bw["evidence_sha256"])


if __name__ == "__main__":
    unittest.main()
