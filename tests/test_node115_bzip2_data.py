"""Tests for RE-002-node115-bzip2-data: bzip2-sys tables and merged constants referenced by bzip2 code in node #115."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-bzip2-data"
SHARD_REL = "research/data-windows/dep-native-libraries-bzip2-data.json"

_SPEC = importlib.util.spec_from_file_location("_bzip2_data_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)


class TestBzip2Data(unittest.TestCase):
    def test_check(self):
        self.assertEqual(verify.check(), dict(pieces=38, windows=31, bytes=3712, already_registered=7, bzip2_targets=39, unreferenced=0, shared=6))

    def test_shard_and_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(SHARD_REL, reg["shards"])
        for name in ("pool.bin", "records.json"):
            rel = "research/work-items/RE-002-node115-bzip2-data/" + name
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        rows = json.loads((ROOT / SHARD_REL).read_text())["data_windows"]
        self.assertEqual((len(rows), sum(w["size"] for w in rows)), (31, 3712))
        self.assertTrue(all(w["section"] in (".rodata", ".data") and w["dependency"] == "native-libraries" for w in rows))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-bzip2-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'pool.bin', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
