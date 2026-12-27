"""RE-011 issue 3917: &str constants (serde invalid-length messages) owned by bridge code."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-expected-strs"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import strs  # noqa: E402
import byte_progress  # noqa: E402


class BridgeExpectedStrs115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'offline.log', 'probe-src/Cargo.toml', 'probe-src/src/lib.rs', 'probe.bin', 'records.json', 'strs.py', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        strs.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 7)
        self.assertEqual(doc["probe_records"], 3)
        self.assertTrue(all(strs.wanted(r["text"]) for r in doc["records"]))

    def test_probe_source_has_each_text(self):
        src = (PACKET / "probe-src/src/lib.rs").read_text()
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            self.assertIn("&" + json.dumps(r["text"]) + " }", src)

    def test_owner_rule_snapshot(self):
        windows = {}
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in before(json.loads(path.read_text()).get("windows", [])):
                if w.get("target") == "node115":
                    windows.setdefault(w["id"], (w["component"], w.get("dependency")))
        inventory = {}
        rows = (ROOT / "research/work-items/RE-011-i3917-bridge-function-inventory/inventory.tsv").read_text()
        for line in rows.splitlines()[1:]:
            row = line.split(chr(9))
            inventory[row[0]] = row[3]
        for r in json.loads((PACKET / "target.json").read_text())["records"]:
            self.assertEqual(len(r["functions"]), len(r["function_windows"]))
            untagged = 0
            for f, w in zip(r["functions"], r["function_windows"]):
                if w.startswith("inventory-"):
                    self.assertIn(inventory.get(f), ("A", "B", "C", "E"), (r["address"], f))
                    untagged += 1
                elif windows.get(w, (None, None))[1] is None:
                    self.assertEqual(windows.get(w), ("bridge", None), (r["address"], w))
                    untagged += 1
            self.assertTrue(untagged, r["address"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-bridge-expected-str-")]
        self.assertEqual(len(mine), 7)
        self.assertEqual(sum(r["bytes"] for r in mine), 112)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "bridge"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
