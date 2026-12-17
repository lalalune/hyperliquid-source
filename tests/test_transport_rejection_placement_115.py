"""Independent placement controls for #115 TCP rejection encoding."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-rejection-placement"
p = runpy.run_path(str(PACKET / "rebuild.py"))


class RejectionPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.row = json.loads((PACKET / "records.json").read_text())
        cls.im = p["probe"]["image"]()
        cls.src = bytes.fromhex((p["OLD"] / "rebuilt.hex").read_text())
        cls.obj = json.loads((p["OLD"] / "records.json").read_text())["object"]
        cls.fields = cls.obj["relocations"]
        cls.placed = bytes.fromhex((PACKET / "placed.hex").read_text())
        cls.symbols = {int(k): v for k, v in cls.row["symbols"].items()}

    def test_replay(self):
        actual = p["build"](self.im, self.src, self.obj, self.row["cleanup"])
        self.assertEqual(actual, (self.placed, self.row))
        self.assertEqual(self.row["comparison"]["raw_equal_bytes"], 383)

    def test_prediction_with_encoder_unreadable(self):
        read = self.im.read

        def guarded(a, n):
            self.assertTrue(a + n <= p["START"] or a >= p["END"])
            return read(a, n)

        with patch.object(self.im, "read", guarded):
            symbols, drops = p["predict"](self.im, self.obj, self.row["cleanup"])
        self.assertEqual(symbols, self.symbols)
        self.assertEqual([list(pair) for pair in drops], self.row["drop_candidates"])

    def test_redirected_fields_and_other_cleanup(self):
        for off in self.symbols:
            wrong = self.symbols.copy()
            wrong[off] += 1
            self.assertNotEqual(p["place"](self.src, self.fields, wrong), self.placed)
        wrong = self.symbols.copy()
        wrong[365], wrong[237] = self.row["drop_candidates"][1]
        self.assertNotEqual(p["place"](self.src, self.fields, wrong), self.placed)
        with self.assertRaises(ValueError):
            p["place"](self.src, self.fields[:-1], self.symbols)

    def test_source_corruption(self):
        fields = {i+j for i in self.symbols for j in range(4)}
        for i in range(len(self.src)):
            changed = bytearray(self.src)
            changed[i] ^= 1
            if i in fields:
                with self.assertRaisesRegex(ValueError, "unlinked field"):
                    p["place"](changed, self.fields, self.symbols)
            else:
                self.assertNotEqual(p["place"](changed, self.fields, self.symbols), self.placed)
