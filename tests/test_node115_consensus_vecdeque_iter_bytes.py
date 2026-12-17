import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-vecdeque-iter-bytes"
IDS = {"node115-fp-re008-vecdeque-iter-24cdad0": (0x24cdad0, 0x24cdb3f),
       "node115-fp-re008-vecdeque-iter-2e066f0": (0x2e066f0, 0x2e067bb),
       "node115-fp-re008-vecdeque-iter-262da90": (0x262da90, 0x262dad9)}


class VecDequeIterBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("vecdeque_iter_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_windows(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmps = mod.check()
        self.assertEqual([(c["bytes"], c["relocation_bytes"], c["raw_equal_bytes"]) for c in cmps], [(111, 0, 111), (203, 12, 191), (73, 4, 69)])

    def test_records_callers_and_controls(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], list(IDS.values()))
        self.assertEqual([len(r["direct_callers"]) for r in recs], [4, 4, 1])
        for r, cgu4 in zip(recs, (True, True, True)):
            ctl = dict((c["name"], c) for c in r["controls"])
            self.assertEqual(sorted(ctl), ["codegen-units=1", "codegen-units=4"])
            self.assertFalse(ctl["codegen-units=1"].get("comparison", {}).get("relocation_qualified"))
            self.assertEqual(bool(ctl["codegen-units=4"].get("comparison", {}).get("relocation_qualified")), cgu4)

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        for wid, (start, end) in IDS.items():
            rows = [w for w in reg["windows"] if w["id"] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (start, end, "consensus"))


if __name__ == "__main__":
    unittest.main()
