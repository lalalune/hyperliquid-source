import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import update_file_checksum115 as m
class _I(int):
    def __and__(self, other): return 0
class _D(dict):
    def __getitem__(self, k): return {"name": "lied"}
GEN = {"checksum_generator": {"name": "g"}}
class UpdateShape(unittest.TestCase):
    def test_malformed_refused(self):
        for writer, data in [
            ([("checksum_generator", None)], {"ptr": "b", "len": 1}),
            ({"checksum_generator": None, "x": 1}, {"ptr": "b", "len": 1}),
            ({}, {"ptr": "b", "len": 1}),
            ({"checksum_generator": "g"}, {"ptr": "b", "len": 1}),
            (_D(checksum_generator=None), {"ptr": "b", "len": 1}),
            ({"checksum_generator": {"name": 7}}, {"ptr": "b", "len": 1}),
            (GEN, {"ptr": 9, "len": 1}), (GEN, {"ptr": "b", "len": True}),
            (GEN, {"ptr": "b", "len": _I(5)}), (GEN, {"ptr": "b", "len": 1.0}),
            (GEN, {"ptr": "b"}), (GEN, {"ptr": "b", "len": 1, "x": 2}),
            (GEN, "junk")]:
            with self.assertRaises(ValueError, msg=repr((writer, data))):
                m.update(writer, data)
    def test_well_formed_preserved(self):
        # Null generator returns before the Slice is read.
        self.assertEqual(m.update({"checksum_generator": None}, "junk"),
                         {"called": False, "update_call": None})
        out = m.update(GEN, {"ptr": "heap", "len": (1 << 64) + 3})
        self.assertTrue(out["called"]); self.assertEqual(out["update_call"]["n"], 3)
        self.assertEqual(out["update_call"]["this"], "g")
if __name__ == "__main__": unittest.main()
