"""RE-012 #3927: the node/src panic Locations of node #115 outside consensus, as data windows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-node-src-locations"
spec = importlib.util.spec_from_file_location("node_src_locations_i3927", PACKET / "locations.py")
locations = importlib.util.module_from_spec(spec)
spec.loader.exec_module(locations)
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class NodeSrcLocations115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        self.assertEqual(locations.verify(), (342, 21))
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len({(r["file"], r["line"], r["column"]) for r in doc["records"]}), 244)

    def test_probe_source_places_calls(self):
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            text = (PACKET / "probe-src" / r["file"]).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-node-runtime-location-")]
        self.assertTrue(all(r["raw_equal"] and r["component"] == "node-runtime" and not r.get("dependency") for r in mine))
        size = {s: [r["bytes"] for r in mine if r["section"] == s] for s in (".data.rel.ro", ".rodata")}
        # 342 Locations and 21 names. The packet of the crate builds registers 27 and 1 of them.
        self.assertEqual({s: (len(b), sum(b)) for s, b in size.items()}, {".data.rel.ro": (315, 7560), ".rodata": (20, 475)})


if __name__ == "__main__":
    unittest.main()
