import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-quorum-placement"
spec = importlib.util.spec_from_file_location("abci_quorum", PACKET / "rebuild.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


class QuorumPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = q.Target()
        cls.units = q.archived()
        cls.report = json.loads((PACKET / "records.json").read_bytes())

    def test_complete_fdes(self):
        self.assertEqual(self.report, q.replay(self.target, self.units))
        self.assertEqual((self.report["before"], self.report["after"]), (657, 753))

    def test_corruption(self):
        count = 0
        for row in self.report["rows"]:
            start = row["start"]
            native = self.target.body(start)
            code, fields = self.units[row["method"]]
            preds = row["fields"]
            with self.assertRaises(ValueError):
                q.place(start, code, fields[:-1], preds)
            for i, pred in enumerate(preds):
                modified = preds.copy()
                modified[i] = dict(pred, destination_va=pred["destination_va"]+8)
                bad = q.place(start, code, fields, modified)
                self.assertTrue(q.compare(bad, native, fields)["relocation_qualified"])
                self.assertNotEqual(bad, native)
                count += 1
            for addr in row["stores"]:
                bad = bytearray(code)
                bad[int(addr, 16)-start+4] ^= 1
                self.assertFalse(q.compare(bad, native, fields)["relocation_qualified"])
        self.assertEqual(count, 24)

    def test_swapped_variant_pointers(self):
        for row in self.report["rows"]:
            if row["method"] != "visit_str":
                continue
            table = row["fields"][0]["destination_va"]
            rel = self.target.relative
            first, second = rel[table], rel[table+16]
            try:
                rel[table], rel[table+16] = second, first
                with self.assertRaisesRegex(ValueError, "variant ordering"):
                    q.check_table(self.target, table)
            finally:
                rel[table], rel[table+16] = first, second
