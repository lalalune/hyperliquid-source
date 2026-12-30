"""RE-011 issue 3912: &str constants (serde invalid-length messages) owned by action-wire code."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
PACKET = ROOT / "research/work-items/RE-011-i3912-action-wire-expected-strs"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import strs  # noqa: E402
import byte_progress  # noqa: E402


class ActionWireExpectedStrs115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-four-list-owner-moves/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'holders.tsv', 'moves.tsv', 'offline.log', 'owner_moves.py', 'shared-with-other-lists.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        strs.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 100)
        self.assertEqual(doc["probe_records"], 54)
        self.assertTrue(all(strs.wanted(r["text"]) for r in doc["records"]))

    def test_probe_source_has_each_text(self):
        src = (PACKET / "probe-src/src/lib.rs").read_text()
        for r in json.loads((PACKET / "records.json").read_text())["records"]:
            self.assertIn("&" + json.dumps(r["text"]) + " }", src)

    def test_owner_rule_snapshot(self):
        windows = {}
        for w in before(byte_progress.load_registry(ROOT)["windows"]):
            if w.get("target") == "node115":
                windows.setdefault(w["id"], (w["component"], w.get("dependency")))
        inventory = {}
        rows = (ROOT / "research/work-items/RE-010-node115-action-wire-function-inventory/inventory.tsv").read_text()
        for line in rows.splitlines()[1:]:
            row = line.split(chr(9))
            inventory[row[0]] = row[3]
        for r in json.loads((PACKET / "target.json").read_text())["records"]:
            self.assertEqual(len(r["functions"]), len(r["function_windows"]))
            untagged = 0
            for f, w in zip(r["functions"], r["function_windows"]):
                if w.startswith("inventory-"):
                    self.assertIn(inventory.get(f), ("A", "B", "M", "C"), (r["address"], f))
                    untagged += 1
                elif windows.get(w, (None, None))[1] is None:
                    self.assertEqual(windows.get(w), ("action-wire", None), (r["address"], w))
                    untagged += 1
            self.assertTrue(untagged, r["address"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-action-wire-expected-str-")]
        self.assertEqual(len(mine), 100)
        self.assertEqual(sum(r["bytes"] for r in mine), 1600)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "action-wire"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
