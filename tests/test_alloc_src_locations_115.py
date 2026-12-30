"""RE-001 issue 11390: sysroot alloc/src panic Location records of node 115 as rust-alloc data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alloc-src-locations"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import locations  # noqa: E402
import byte_progress  # noqa: E402


class AllocSrcLocations115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-alloc-src-locations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'locations.py', 'offline.log', 'probe-src/library/alloc/src/borrow.rs', 'probe-src/library/alloc/src/collections/btree/map.rs', 'probe-src/library/alloc/src/collections/btree/map/entry.rs', 'probe-src/library/alloc/src/collections/btree/navigate.rs', 'probe-src/library/alloc/src/collections/btree/node.rs', 'probe-src/library/alloc/src/collections/btree/search.rs', 'probe-src/library/alloc/src/collections/vec_deque/mod.rs', 'probe-src/library/alloc/src/fmt.rs', 'probe-src/library/alloc/src/lib.rs', 'probe-src/library/alloc/src/raw_vec/mod.rs', 'probe-src/library/alloc/src/slice.rs', 'probe-src/library/alloc/src/str.rs', 'probe-src/library/alloc/src/string.rs', 'probe-src/library/alloc/src/sync.rs', 'probe-src/library/alloc/src/vec/mod.rs', 'probe-src/library/alloc/src/vec/spec_from_iter_nested.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        self.assertTrue(locations.verify())
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 377)
        self.assertEqual(doc["probe_records"], 66)
        self.assertEqual(len({(r["file"], r["line"], r["column"]) for r in doc["records"]}), 66)

    def test_probe_source_places_calls(self):
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            rel = r["file"][len(locations.COMMIT) + 1:]
            text = (PACKET / "probe-src" / rel).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_target_split(self):
        doc = json.loads((PACKET / "target.json").read_text())
        self.assertEqual(len(doc["records"]), 377)
        self.assertEqual(len(doc["already_registered"]), 41)
        self.assertTrue(all(r["file"].startswith(locations.PREFIX) for r in doc["records"] + doc["already_registered"]))
        self.assertFalse({r["address"] for r in doc["records"]} & {r["address"] for r in doc["already_registered"]})

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        # Another packet may have registered the same extent first; every record is still compared exactly once.
        wanted = {int(r["address"], 16) for r in json.loads((PACKET / "records.json").read_text())["records"]}
        covering = [r for r in coverage["data_windows"] if r["start"] in wanted]
        self.assertEqual((len(wanted), len(covering)), (377, 377))
        self.assertEqual(sum(r["bytes"] for r in covering), 9048)
        self.assertTrue(all(r["raw_equal"] for r in covering))
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-alloc-location-")]
        self.assertLessEqual({r["start"] for r in mine}, wanted)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "foundation"
                            and r.get("dependency") == "rust-alloc" and r["section"] == ".data.rel.ro" for r in mine))
        starts = sorted((r["start"], r["end"]) for r in coverage["data_windows"])
        self.assertFalse([a for a, b in zip(starts, starts[1:]) if b[0] < a[1]])


if __name__ == "__main__":
    unittest.main()
