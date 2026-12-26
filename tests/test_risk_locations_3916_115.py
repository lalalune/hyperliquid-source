"""RE-007 issue 3916: l1/src/clearinghouse and l1/src/spot_clearinghouse panic Location records of node 115 as data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-locations"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import locations  # noqa: E402
import byte_progress  # noqa: E402


class RiskLocations115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'locations.py', 'offline.log', 'probe.bin', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/l1/Cargo.toml', 'probe-src/l1/src/clearinghouse/clearinghouse.rs', 'probe-src/l1/src/clearinghouse/cl_trait.rs', 'probe-src/l1/src/clearinghouse/impl_first_dex.rs', 'probe-src/l1/src/clearinghouse/margin_table.rs', 'probe-src/l1/src/clearinghouse/oracle/oracle_kind.rs', 'probe-src/l1/src/clearinghouse/oracle/oracle.rs', 'probe-src/l1/src/clearinghouse/oracle/reference_oracle.rs', 'probe-src/l1/src/clearinghouse/position_map.rs', 'probe-src/l1/src/clearinghouse/position.rs', 'probe-src/l1/src/clearinghouse/user_state.rs', 'probe-src/l1/src/lib.rs', 'probe-src/l1/src/spot_clearinghouse/cl_trait.rs', 'probe-src/l1/src/spot_clearinghouse/impl_outcome.rs', 'probe-src/l1/src/spot_clearinghouse/spot_clearinghouse.rs', 'probe-src/l1/src/spot_clearinghouse/types.rs', 'readers.py', 'readers.tsv', 'README.md', 'records.json', 'target.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        locations.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 82)
        self.assertEqual(doc["probe_records"], 50)
        self.assertEqual(len({(r["file"], r["line"], r["column"]) for r in doc["records"]}), 50)

    def test_probe_source_places_calls(self):
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            text = (PACKET / "probe-src" / r["file"]).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_files_are_risk_patterns(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertTrue(all(r["file"].startswith(("l1/src/clearinghouse/", "l1/src/spot_clearinghouse/")) for r in doc["records"]))

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-risk-location-")]
        self.assertEqual(len(mine), 82)
        self.assertEqual(sum(r["bytes"] for r in mine), 1968)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "risk"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
