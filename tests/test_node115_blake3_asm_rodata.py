"""Tests for RE-002-node115-blake3-asm-rodata: .rodata of the BLAKE3 SIMD assembly units in node #115."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-blake3-asm-rodata"
SHARD_REL = "research/data-windows/dep-native-libraries-blake3-asm-rodata.json"

_SPEC = importlib.util.spec_from_file_location("_blake3_asm_rodata_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)


class TestBlake3AsmRodata(unittest.TestCase):
    def test_offline_check(self):
        self.assertEqual(verify.offline_check(), dict(windows=4, bytes=960, blake3_rodata_targets=46))

    def test_shard_and_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(SHARD_REL, reg["shards"])
        for name in ("pool.bin", "records.json"):
            rel = "research/work-items/RE-002-node115-blake3-asm-rodata/" + name
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        rows = json.loads((ROOT / SHARD_REL).read_text())["data_windows"]
        self.assertEqual((len(rows), sum(w["size"] for w in rows)), (4, 960))
        self.assertTrue(all(w["section"] == ".rodata" and w["dependency"] == "native-libraries" for w in rows))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-blake3-asm-rodata/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'pool.bin', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
