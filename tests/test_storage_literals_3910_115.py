"""RE-009 issue 3910: storage .rodata literal inputs as data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-literals"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import literals  # noqa: E402
import byte_progress  # noqa: E402


class StorageLiterals115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'build.sh', 'literals.py', 'records.json', 'compiled.bin', 'offline.log'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        self.assertEqual(literals.verify(), (12, 367))
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["metrics"]["first_party_bytes"], 162)
        self.assertEqual(doc["metrics"]["dependency_bytes"],
                         {"rust-alloc": 132, "rust-core": 43, "vendored-crates": 30})

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-storage-literal-")]
        self.assertEqual(len(mine), 12)
        self.assertEqual(sum(r["bytes"] for r in mine), 367)
        self.assertTrue(all(r["raw_equal"] and not r["relocation_bytes"] and r["component"] == "storage"
                            and r["section"] == ".rodata" for r in mine))


if __name__ == "__main__":
    unittest.main()
