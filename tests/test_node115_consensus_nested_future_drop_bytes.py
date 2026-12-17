import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-nested-future-drop-bytes"
IDS = {
    "node115-fp-re008-nested-future-drop-5a48650": (0x5a48650, 0x5a486c3),
    "node115-fp-re008-nested-future-drop-5a44740": (0x5a44740, 0x5a447a1),
    "node115-fp-re008-nested-future-drop-5a486d0": (0x5a486d0, 0x5a48720),
    "node115-fp-re008-nested-future-drop-5a44a60": (0x5a44a60, 0x5a44aa0),
    "node115-fp-re008-nested-future-drop-5b133d0": (0x5b133d0, 0x5b1340e),
    "node115-fp-re008-nested-future-drop-2aa29c0": (0x2aa29c0, 0x2aa29fe),
    "node115-fp-re008-nested-future-drop-2c8e900": (0x2c8e900, 0x2c8e93e),
    "node115-fp-re008-nested-future-drop-2aa2190": (0x2aa2190, 0x2aa21f4),
    "node115-fp-re008-nested-future-drop-2c8e090": (0x2c8e090, 0x2c8e0f4),
    "node115-fp-re008-nested-future-drop-2aaa060": (0x2aaa060, 0x2aaa0dc),
    "node115-fp-re008-nested-future-drop-2c928c0": (0x2c928c0, 0x2c9293c),
    "node115-fp-re008-nested-future-drop-2ab4880": (0x2ab4880, 0x2ab4921),
    "node115-fp-re008-nested-future-drop-2c9a120": (0x2c9a120, 0x2c9a1c1),
    "node115-fp-re008-nested-future-drop-2aad8a0": (0x2aad8a0, 0x2aad8e7),
    "node115-fp-re008-nested-future-drop-5a56f00": (0x5a56f00, 0x5a56f94),
    "node115-fp-re008-nested-future-drop-2df9c40": (0x2df9c40, 0x2df9ce3),
    "node115-fp-re008-nested-future-drop-2aba8d0": (0x2aba8d0, 0x2aba915),
    "node115-fp-re008-nested-future-drop-2c9dc30": (0x2c9dc30, 0x2c9dc75),
    "node115-fp-re008-nested-future-drop-2ac9270": (0x2ac9270, 0x2ac92cf),
    "node115-fp-re008-nested-future-drop-2a931a0": (0x2a931a0, 0x2a93269),
    "node115-fp-re008-nested-future-drop-2c820f0": (0x2c820f0, 0x2c821b9),
}


class NestedFutureDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("nested_future_drop_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmps = mod.check()
        self.assertEqual([(c["bytes"], c["relocation_bytes"]) for c in cmps], [(115, 16), (97, 16), (80, 12), (64, 12), (62, 16), (62, 16), (62, 16), (100, 28), (100, 28), (124, 24), (124, 24), (161, 40), (161, 40), (71, 16), (148, 28), (163, 36), (69, 12), (69, 12), (95, 24), (201, 36), (201, 36)])
        for c in cmps:
            self.assertEqual(c["equal_non_relocation_bytes"], c["non_relocation_bytes"])
            self.assertTrue(c["relocation_qualified"])

    def test_records_callers_and_controls(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], list(IDS.values()))
        self.assertEqual([len(r["direct_callers"]) for r in recs], [1, 1, 1, 1, 8, 1, 1, 2, 2, 1, 1, 54, 46, 7, 3, 25, 5, 5, 5, 36, 34])
        for r in recs:
            self.assertEqual(sorted(c["name"] for c in r["controls"]), ["codegen-units=16", "codegen-units=4"])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        for wid, (start, end) in IDS.items():
            rows = [w for w in reg["windows"] if w["id"] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (start, end, "consensus"))


if __name__ == "__main__":
    unittest.main()
