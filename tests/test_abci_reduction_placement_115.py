import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-reduction-placement"
spec = importlib.util.spec_from_file_location("abci_reduction", PACKET / "rebuild.py")
drop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drop)


class ReductionPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.units = drop.archive()
        cls.report, cls.linked = drop.replay(cls.units)

    def test_complete_replay(self):
        self.assertEqual(self.report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(self.linked, (PACKET / "linked.bin").read_bytes())
        self.assertEqual((self.report["before"], self.report["after"]), (753, 836))

    def test_missing_and_dirty_fields(self):
        for row in self.report["rows"]:
            body, _ = self.units[row["role"]]
            with self.assertRaises(ValueError):
                drop.place(row["start"], body, row["fields"][1:])
            dirty = bytearray(body)
            dirty[158] = 1
            with self.assertRaisesRegex(ValueError, "placeholder"):
                drop.place(row["start"], dirty, row["fields"])

    def test_wrong_copy_on_normal_and_unwind_paths(self):
        wrong_rows = 0
        for row in self.report["rows"]:
            body, fields = self.units[row["role"]]
            relas = [r for r, _ in fields]
            native = self.linked[row["offset"]:row["offset"]+len(body)]
            for i, pred in enumerate(row["fields"]):
                dest = pred["destination"]
                if pred["symbol"] == "row":
                    dest, = [addr for addr in drop.ROWS if addr != dest]
                    wrong_rows += 1
                else:
                    dest += 8
                fields_copy = row["fields"].copy()
                fields_copy[i] = dict(pred, destination=dest)
                bad = drop.place(row["start"], body, fields_copy)
                self.assertNotEqual(bad, native)
                self.assertTrue(drop.compare(bad, native, relas)["relocation_qualified"])
            for index in (0, 61, 157):
                bad = bytearray(body)
                bad[index] ^= 1
                self.assertFalse(drop.compare(bad, native, relas)["relocation_qualified"])
        self.assertEqual(wrong_rows, 8)
