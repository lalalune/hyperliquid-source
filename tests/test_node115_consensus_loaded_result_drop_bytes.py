import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes"
IDS = dict([("node115-fp-re008-loaded-result-drop-5b0ef30", (0x5b0ef30, 0x5b0efab)), ("node115-fp-re008-loaded-result-drop-57d99a0", (0x57d99a0, 0x57d9a34)), ("node115-fp-re008-loaded-result-drop-5a41b30", (0x5a41b30, 0x5a41bda)), ("node115-fp-re008-loaded-result-drop-5a456b0", (0x5a456b0, 0x5a45719))])


class LoadedResultDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("loaded_result_drop_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmps = mod.check()
        self.assertEqual([(c["bytes"], c["relocation_bytes"]) for c in cmps], [(123, 16), (148, 20), (170, 20), (105, 20)])
        for c in cmps:
            self.assertEqual(c["equal_non_relocation_bytes"], c["non_relocation_bytes"])
            self.assertTrue(c["relocation_qualified"])

    def test_records_callers_and_controls(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], list(IDS.values()))
        self.assertEqual([len(r["direct_callers"]) for r in recs], [1, 1, 2, 1])
        for r in recs:
            self.assertEqual(sorted(c["name"] for c in r["controls"]), ["codegen-units=1", "codegen-units=16"])
            dests = [d.get("direct_call") for d in r["target_relocation_destinations"]]
            self.assertTrue(0x5b50990 in dests or 0x5b4db60 in dests or 0x5b4c550 in dests)
        self.assertIn(0x57e1970, [d.get("direct_call") for d in recs[1]["target_relocation_destinations"]])
        self.assertIn(0x5a4b050, [d.get("direct_call") for d in recs[3]["target_relocation_destinations"]])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        for wid, (start, end) in IDS.items():
            rows = [w for w in reg["windows"] if w["id"] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (start, end, "consensus"))


if __name__ == "__main__":
    unittest.main()
