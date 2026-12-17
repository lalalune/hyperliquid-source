"""Issue #3911. Placement and corruption controls for the #115 shared greeting encoder."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-shared-encode"
p = runpy.run_path(str(PACKET / "rebuild.py"))


class SharedEncoder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.row = json.loads((PACKET / "records.json").read_text())
        cls.im = p["image"]()
        cls.src = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.placed = bytes.fromhex((PACKET / "placed.hex").read_text())
        cls.refs = cls.row["object"]["relocations"]
        cls.symbols = {int(k): v for k, v in cls.row["symbols"].items()}

    def test_replay_without_reading_the_encoder(self):
        read = self.im.read

        def guarded(a, n):
            self.assertTrue(a + n <= p["START"] or a >= p["END"], hex(a))
            return read(a, n)

        with patch.object(self.im, "read", guarded):
            symbols, candidates = p["predict"](self.im, self.src, self.row["object"])
        self.assertEqual(symbols, self.symbols)
        self.assertEqual(candidates, self.row["candidates"])
        self.assertEqual(p["place"](self.src, self.refs, symbols), self.placed)
        self.assertEqual(self.im.read(p["START"], 901), self.placed)

    def test_every_operand_matters(self):
        for off in self.symbols:
            wrong = self.symbols | {off: self.symbols[off] + 1}
            self.assertNotEqual(p["place"](self.src, self.refs, wrong), self.placed)
        others = [a for a in self.row["candidates"]["schedulers"] if a != self.symbols[70]]
        self.assertEqual(len(others), 13)
        for a in others:
            self.assertNotEqual(p["place"](self.src, self.refs, self.symbols | {70: a}), self.placed)
        drop, io = self.row["candidates"]["drops"][1]
        self.assertNotEqual(p["place"](self.src, self.refs, self.symbols | {861: drop, 366: io}), self.placed)

    def test_source_corruption(self):
        fields = {r["offset"] + i for r in self.refs for i in range(4)}
        tls = {off - i for off in p["TLS"] for i in (1, 2, 3)}
        for i in range(len(self.src)):
            changed = bytearray(self.src)
            changed[i] ^= 1
            if i in fields or i in tls:
                try:
                    result = p["place"](changed, self.refs, self.symbols)
                except ValueError:
                    continue
                self.assertNotIn(i, fields)
                # Only the ModRM register bits may survive the TLS check.
                self.assertIn(i + 1, p["TLS"])
                self.assertNotEqual(result, self.placed)
            else:
                self.assertNotEqual(p["place"](changed, self.refs, self.symbols), self.placed)

    def test_shape_and_operation_checks(self):
        for body in (self.src[:-1], self.src + b"\0"):
            with self.assertRaisesRegex(ValueError, "placement coverage"):
                p["place"](body, self.refs, self.symbols)
        with self.assertRaisesRegex(ValueError, "placement coverage"):
            p["place"](self.src, self.refs[:-1], self.symbols)
        changed = bytearray(self.src)
        changed[27] = 0xE9
        with self.assertRaisesRegex(ValueError, "operation 28"):
            p["predict"](self.im, changed, self.row["object"])


if __name__ == "__main__":
    unittest.main()
