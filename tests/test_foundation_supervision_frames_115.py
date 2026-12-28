"""RE-002 #11364. #115 setup and launch frame corruption controls."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-foundation-supervision"
p = runpy.run_path(str(HERE / "replay.py"))


class SupervisionFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = p["uc"].load_target()

    def setUp(self):
        self.doc = json.loads((HERE / "records.json").read_text())

    def test_ledger_and_cleanup(self):
        ledger, edges = p["compare"](self.doc, self.image)
        self.assertEqual(ledger, (HERE / "results.tsv").read_text())
        self.assertEqual(json.loads(json.dumps(edges)), json.loads((HERE / "edges.json").read_text()))

    def test_tls_displacement(self):
        image = Mock(wraps=self.image)

        def body(a, n):
            data = bytearray(self.image.body(a, n))
            if a == p["THREAD"]:
                data[42] ^= 1
            return bytes(data)

        image.body.side_effect = body
        with self.assertRaisesRegex(ValueError, "body digests"):
            p["place"](self.doc["rows"][2], image)

    def test_task_interest_and_tls_names(self):
        task = self.doc["rows"][3]
        task["addends"][task["relocations"].index([351, 2])] = -4
        with self.assertRaisesRegex(ValueError, "relocation or addend"):
            p["place"](task, self.image)
        thread = self.doc["rows"][2]
        thread["names"][0] = "other"
        with self.assertRaisesRegex(ValueError, "operand symbol"):
            p["place"](thread, self.image)

    def test_padding_counts(self):
        control = self.doc["control"]
        control["frame"]["cfa"] = control["frame"]["cfa"][:-8]
        with self.assertRaisesRegex(ValueError, "CFA control"):
            p["compare"](self.doc, self.image)

    def test_wrong_instrumented_cleanup(self):
        image = Mock(wraps=self.image, data=self.image.data)

        def frame(a):
            row = self.image.frame(a)
            if a != p["TASK"]:
                return row
            return dict(row, sites=[(b, n, 0x15D6D20-a if a+d == 0x15D6CDD else d, action)
                                    for b, n, d, action in row["sites"]])

        image.frame.side_effect = frame
        with self.assertRaisesRegex(ValueError, "landing"):
            p["edges"](image)

    def test_truncated_fde(self):
        row = self.doc["rows"][0]
        row["fde_bytes"] -= 1
        with self.assertRaisesRegex(ValueError, "source FDE length"):
            p["place"](row, self.image)
