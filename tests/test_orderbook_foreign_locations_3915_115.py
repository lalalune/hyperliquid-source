"""RE-006 issue 3915: panic Location records read by orderbook functions and owned by other modules, as data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-orderbook-foreign-locations"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import locations  # noqa: E402
import byte_progress  # noqa: E402


class ForeignLocations115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-foreign-locations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.toml', 'probe-src/hl/z_vendor/hashbrown-0.15.2/src/raw/mod.rs', 'probe-src/hl/z_vendor/indexmap/src/map.rs', 'probe-src/hl/z_vendor/itoa/src/lib.rs', 'probe-src/hl/z_vendor/rmp-serde/src/encode.rs', 'probe-src/l1/Cargo.toml', 'probe-src/l1/src/dex_registry/clearinghouses.rs', 'probe-src/l1/src/dex_registry/perp_dex.rs', 'probe-src/l1/src/lib.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        locations.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 10)
        self.assertEqual(doc["probe_records"], 8)
        owners = [(r["component"], r["dependency"] or "") for r in doc["records"]]
        self.assertEqual(owners.count(("dex-registry", "")), 4)
        self.assertEqual(owners.count(("orderbook", "vendored-crates")), 6)

    def test_probe_source_places_calls(self):
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            vendored = r["file"].startswith(locations.VENDOR)
            path = PACKET / "probe-src" / (("hl/" + r["file"][len(locations.VENDOR):]) if vendored else r["file"])
            text = path.read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-ob-foreign-location-")]
        self.assertEqual(len(mine), 10)
        self.assertEqual(sum(r["bytes"] for r in mine), 240)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
