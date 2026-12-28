"""Offline verification & negative controls for RE-001 SmallMap JSON Wave 3."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-foundation-small-map-json-wave3"
SHARD = ROOT / "research/byte-windows/foundation-small-map-json-wave3.json"


class FoundationSmallMapJsonWave3Tests(unittest.TestCase):
    def test_manifest_and_zero_registry_lock(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-small-map-json-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'build.sh', 'models.rs', 'offline.log', 'pairs/Cargo.toml', 'pairs/src/lib.rs', 'records.json', 'replay.py', 'small_map/Cargo.toml', 'small_map/src/build.rs', 'small_map/src/de.rs', 'small_map/src/lib.rs', 'small_map/tests/json.rs', 'src/bin/drop_only.rs', 'src/main.rs'])
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 11)
        lock = (PKT / "Cargo.lock").read_text()
        self.assertNotIn("registry+https", lock)

    def test_replay_matches_node115_and_shard(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "replay.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ambiguous 0", proc.stdout)
        shard = json.loads(SHARD.read_text())
        ws = shard["windows"]
        self.assertGreaterEqual(len(ws), 40)
        self.assertGreaterEqual(sum(w["end"] - w["start"] for w in ws), 12000)

    def test_negative_control_byte_flip_rejected(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "re002_sm_neg3", ROOT / "research/work-items/RE-002-node115-elf-json-small-map/replay.py"
        )
        base = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(base)
        rec = json.loads((PKT / "records.json").read_text())
        img = base.Image()
        sample = rec["records"][0]
        model = rec["models"][sample["model"]]
        code = img.read(sample["start"], sample["end"] - sample["start"], ".text")
        self.assertIsNotNone(base.match(model, code, sample["start"], img))
        fixed = {f["offset"] + j for f in model["fields"] for j in range(4)}
        flip_at = next(i for i in range(len(code)) if i not in fixed)
        bad = bytearray(code)
        bad[flip_at] ^= 0xFF
        self.assertIsNone(base.match(model, bytes(bad), sample["start"], img))


if __name__ == "__main__":
    unittest.main()
