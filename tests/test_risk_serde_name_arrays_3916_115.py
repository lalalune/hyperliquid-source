"""RE-007 issue 3916: serde name arrays (FIELDS / VARIANTS) owned by risk code."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-serde-name-arrays"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import names  # noqa: E402
import byte_progress  # noqa: E402


class RiskSerdeNameArrays115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-serde-name-arrays/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'names.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/src/lib.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        names.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 32)
        self.assertEqual(doc["probe_records"], 11)
        self.assertEqual(sum(r["count"] for r in doc["records"]), 115)
        self.assertTrue(all(r["count"] == len(r["names"]) <= r["run"] for r in doc["records"]))

    def test_probe_source_has_each_array(self):
        src = (PACKET / "probe-src/src/lib.rs").read_text()
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            self.assertIn("&[" + ", ".join(json.dumps(x) for x in r["names"]) + "] }", src)

    def test_owner_rule_snapshot(self):
        windows = {}
        for w in before(byte_progress.load_registry(ROOT)["windows"]):
            if w.get("target") == "node115":
                windows.setdefault(w["id"], (w["component"], w.get("dependency")))
        for r in json.loads((PACKET / "target.json").read_text())["records"]:
            self.assertEqual(len(r["functions"]), len(r["function_windows"]))
            untagged = [windows.get(w) for w in r["function_windows"] if windows.get(w, (None, None))[1] is None]
            self.assertTrue(untagged, r["address"])
            for w in untagged:
                self.assertEqual(w, ("risk", None), r["address"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        # Another packet may have registered the same extent first; every record is still compared exactly once.
        wanted = {int(r["address"], 16) for r in json.loads((PACKET / "records.json").read_text())["records"]}
        covering = [r for r in coverage["data_windows"] if r["start"] in wanted]
        self.assertEqual((len(wanted), len(covering)), (32, 32))
        self.assertEqual(sum(r["bytes"] for r in covering), 1840)
        self.assertTrue(all(r["raw_equal"] for r in covering))
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-risk-serde-names-")]
        self.assertLessEqual({r["start"] for r in mine}, wanted)
        self.assertTrue(all(r["raw_equal"] and r["component"] == "risk" and not r.get("dependency")
                            and r["section"] == ".data.rel.ro" for r in mine))
        self.assertEqual(sum(r["relocation_bytes"] for r in covering), 8 * 115)


if __name__ == "__main__":
    unittest.main()
