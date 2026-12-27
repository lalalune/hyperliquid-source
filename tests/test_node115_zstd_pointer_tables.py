"""Tests for RE-002-node115-zstd-pointer-tables: zstd-sys function-pointer data in .data.rel.ro of node #115."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-zstd-pointer-tables"
SHARD_REL = "research/data-windows/dep-native-libraries-zstd-pointer-tables.json"

_SPEC = importlib.util.spec_from_file_location("_zstd_pointer_tables_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)


class TestZstdPointerTables(unittest.TestCase):
    def test_offline_check(self):
        self.assertEqual(verify.offline_check(), dict(tables=9, bytes=696, non_null=70, null=12))

    def test_shard_and_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(SHARD_REL, reg["shards"])
        for name in ("compiled.bin", "records.json"):
            rel = "research/work-items/RE-002-node115-zstd-pointer-tables/" + name
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        rows = json.loads((ROOT / SHARD_REL).read_text())["data_windows"]
        self.assertEqual([(w["id"], w["address"], w["size"]) for w in rows],
                         [("node115-zstd-ptrtables-64d9ea0", 0x64d9ea0, 696)])
        self.assertEqual(rows[0]["dependency"], "native-libraries")

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-zstd-pointer-tables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
