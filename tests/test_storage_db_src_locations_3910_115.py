"""RE-009 issue 3910: db/src panic Location records of node 115 as data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-locations"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import locations  # noqa: E402
import byte_progress  # noqa: E402


class DbSrcLocations115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        locations.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 28)
        self.assertEqual(doc["probe_records"], 21)
        self.assertEqual(len({(r["file"], r["line"], r["column"]) for r in doc["records"]}), 21)

    def test_probe_source_places_calls(self):
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            text = (PACKET / "probe-src" / r["file"]).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-storage-location-")]
        self.assertEqual(len(mine), 28)
        self.assertEqual(sum(r["bytes"] for r in mine), 672)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "storage"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
