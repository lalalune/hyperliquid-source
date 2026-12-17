import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-four-arc-drop-bytes"
IDS = {
    "node115-fp-re008-four-arc-drop-5a4e6a0": (0x5a4e6a0, 0x5a4e767),
}


class FourArcDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("four_arc_drop_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmps = mod.check()
        self.assertEqual([(c["bytes"], c["relocation_bytes"]) for c in cmps], [(199, 40)])
        for c in cmps:
            self.assertEqual(c["equal_non_relocation_bytes"], c["non_relocation_bytes"])
            self.assertTrue(c["relocation_qualified"])

    def test_records_callers_and_controls(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], list(IDS.values()))
        self.assertEqual([[c["pc"] for c in r["direct_callers"]] for r in recs],
                         [[0x5a4e8e6, 0x5a4ea4c, 0x5a5c306, 0x5a5c324, 0x5a5c3b2, 0x5a7aa3c, 0x5a7b118]])
        controls = {c["name"]: c for c in recs[0]["controls"]}
        self.assertEqual(controls["codegen-units=1"]["source_length"], 118)
        self.assertFalse(controls["codegen-units=1"]["same_length"])
        self.assertEqual(controls["feature flat: S = { a, b, c, d }"]["source_length"], 193)
        for name in ("feature abc: I = { a, b, c }, S = { i, d }", "-Zshare-generics=yes (RUSTC_BOOTSTRAP=1)"):
            self.assertTrue(controls[name]["comparison"]["relocation_qualified"])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        for wid, (start, end) in IDS.items():
            rows = [w for w in reg["windows"] if w["id"] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (start, end, "consensus"))


if __name__ == "__main__":
    unittest.main()
