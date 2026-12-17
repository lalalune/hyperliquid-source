import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-arc-pair-enum-drop-bytes"
IDS = {
    "node115-fp-re008-arc-pair-drop-5a51340": (0x5a51340, 0x5a513a1),
    "node115-fp-re008-arc-pair-enum-drop-5a516f0": (0x5a516f0, 0x5a51774),
}


class ArcPairEnumDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("arc_pair_enum_drop_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmps = mod.check()
        self.assertEqual([(c["bytes"], c["relocation_bytes"]) for c in cmps], [(97, 16), (132, 20)])
        for c in cmps:
            self.assertEqual(c["equal_non_relocation_bytes"], c["non_relocation_bytes"])
            self.assertTrue(c["relocation_qualified"])

    def test_records_callers_and_controls(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], list(IDS.values()))
        self.assertEqual([len(r["direct_callers"]) for r in recs], [3, 2])
        for rec, size in zip(recs, (103, 138)):
            controls = {c["name"]: c for c in rec["controls"]}
            self.assertEqual([controls["codegen-units=%d" % u]["source_length"] for u in (4, 16)], [size, size])
        slots = [[d.get("got_slot") for d in r["target_relocation_destinations"]] for r in recs]
        self.assertEqual(slots[0][:2], slots[1][:2])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        for wid, (start, end) in IDS.items():
            rows = [w for w in reg["windows"] if w["id"] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (start, end, "consensus"))


if __name__ == "__main__":
    unittest.main()
