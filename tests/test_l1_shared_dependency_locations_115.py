"""RE-001 issue 3914: dependency panic Location records read by l1-shared code, as data windows."""
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-dependency-locations"
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location("l1_shared_dependency_locations", PACKET / "locations.py")
locations = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(locations)


class L1SharedDependencyLocations115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-l1-shared-dependency-locations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/hl/z_vendor/indexmap/src/map/core/entry.rs', 'probe-src/hl/z_vendor/rmp-serde/src/encode.rs', 'probe-src/l1deploc/Cargo.toml', 'probe-src/l1deploc/src/lib.rs', 'probe-src/rs/library/alloc/src/collections/btree/navigate.rs', 'probe-src/rs/library/alloc/src/collections/vec_deque/mod.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        locations.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 6)
        self.assertEqual(doc["probe_records"], 5)
        self.assertEqual(len({(r["file"], r["line"], r["column"]) for r in doc["records"]}), 5)

    def test_probe_source_places_calls(self):
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            text = locations.local(PACKET / "probe-src", r["file"]).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_dependency_tags(self):
        doc = json.loads((PACKET / "records.json").read_text())
        tags = collections.Counter(r["dependency"] for r in doc["records"])
        self.assertEqual(tags, {"vendored-crates": 3, "rust-alloc": 3})
        self.assertFalse(any("/l1/src/" in r["file"] for r in doc["records"]))
        self.assertTrue(all(r["l1_shared_functions"] for r in doc["records"]))

    def test_data_windows(self):
        shard = json.loads((ROOT / "research/data-windows/l1-shared-dependency-locations.json").read_text())
        doc = json.loads((PACKET / "records.json").read_text())
        blob = (PACKET / "probe.bin").read_bytes()
        mine = shard["data_windows"]
        self.assertEqual(len(mine), 6)
        self.assertEqual(sum(w["size"] for w in mine), 144)
        node = locations.Node()
        for w, r in zip(mine, doc["records"]):
            self.assertTrue(w["id"].startswith("node115-l1-shared-deplocation-") and w["component"] == "l1-shared")
            self.assertEqual((w["address"], w["section"], w["dependency"]), (int(r["address"], 16), ".data.rel.ro", r["dependency"]))
            body = blob[w["source"]["offset"]:w["source"]["offset"] + 24]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w["source"]["body_sha256"])
            self.assertEqual(body, node.read(w["address"], 24))
        pins = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn("research/data-windows/l1-shared-dependency-locations.json", pins["shards"])
        for name in ("probe.bin", "records.json"):
            self.assertEqual(pins["evidence_sha256"]["research/work-items/RE-001-i3914-l1-shared-dependency-locations/" + name],
                             hashlib.sha256((PACKET / name).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
