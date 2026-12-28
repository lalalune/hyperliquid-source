"""RE-001 issue 3906: dependency panic Location records referenced by foundation code, as data windows."""
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-dependency-locations"
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location("foundation_dependency_locations", PACKET / "locations.py")
locations = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(locations)
import byte_progress


class DependencyLocations115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-dependency-locations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/deploc/Cargo.toml', 'probe-src/deploc/src/lib.rs', 'probe-src/hl/z_vendor/chrono/src/datetime/mod.rs', 'probe-src/hl/z_vendor/hashbrown-0.15.2/src/raw/mod.rs', 'probe-src/hl/z_vendor/parking_lot/src/raw_rwlock.rs', 'probe-src/hl/z_vendor/rmp-serde/src/decode.rs', 'probe-src/hl/z_vendor/serde/src/private/de.rs', 'probe-src/hl/z_vendor/serde_core/src/de/value.rs', 'probe-src/hl/z_vendor/serde_core/src/format.rs', 'probe-src/hl/z_vendor/serde_core/src/ser/impls.rs', 'probe-src/hl/z_vendor/serde_json/src/de.rs', 'probe-src/hl/z_vendor/serde_json/src/read.rs', 'probe-src/hl/z_vendor/serde_json/src/ser.rs', 'probe-src/hl/z_vendor/subtle/src/lib.rs', 'probe-src/hl/z_vendor/tokio/src/runtime/context/runtime_mt.rs', 'probe-src/hl/z_vendor/url/src/lib.rs', 'probe-src/rs/library/alloc/src/collections/btree/map.rs', 'probe-src/rs/library/alloc/src/collections/btree/map/entry.rs', 'probe-src/rs/library/alloc/src/collections/btree/navigate.rs', 'probe-src/rs/library/alloc/src/collections/btree/node.rs', 'probe-src/rs/library/alloc/src/collections/vec_deque/mod.rs', 'probe-src/rs/library/core/src/fmt/builders.rs', 'probe-src/rs/library/core/src/slice/index.rs', 'probe-src/rs/library/core/src/slice/memchr.rs', 'probe-src/rs/library/core/src/time.rs', 'probe-src/rs/library/std/src/sync/once.rs', 'probe-src/rs/library/std/src/sys/thread/unix.rs', 'probe-src/rs/library/std/src/thread/functions.rs', 'probe-src/rs/library/std/src/thread/local.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        locations.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 157)
        self.assertEqual(doc["probe_records"], 49)
        self.assertEqual(len({(r["file"], r["line"], r["column"]) for r in doc["records"]}), 49)

    def test_probe_source_places_calls(self):
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            text = locations.local(PACKET / "probe-src", r["file"]).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_dependency_tags(self):
        doc = json.loads((PACKET / "records.json").read_text())
        tags = collections.Counter(r["dependency"] for r in doc["records"])
        self.assertEqual(tags, {"vendored-crates": 112, "rust-std": 17, "rust-alloc": 17, "rust-core": 11})
        self.assertFalse(any("/base/src/" in r["file"] for r in doc["records"]))

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-foundation-deplocation-")]
        self.assertEqual(len(mine), 157)
        self.assertEqual(sum(r["bytes"] for r in mine), 3768)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r.get("dependency")
                            and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
