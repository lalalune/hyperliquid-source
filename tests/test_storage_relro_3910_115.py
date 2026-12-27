"""RE-009 issue 3910: storage .data.rel.ro inputs as data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-relro"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import relro  # noqa: E402
import byte_progress  # noqa: E402


class StorageRelro115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'build.sh', 'relro.py', 'records.json', 'relro.bin', 'offline.log'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        self.assertEqual(relro.verify(), (36, 976))
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["metrics"]["slots"], 45)
        self.assertEqual(doc["metrics"]["dependency_bytes"],
                         {"rust-alloc": 648, "rust-core": 144, "rust-std": 152, "vendored-crates": 32})

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-storage-relro-")]
        self.assertEqual(len(mine), 36)
        self.assertEqual(sum(r["bytes"] for r in mine), 976)
        self.assertEqual(sum(r["relocation_bytes"] for r in mine), 45 * 8)
        self.assertTrue(all(r["raw_equal"] and r["component"] == "storage" and r.get("dependency")
                            and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
