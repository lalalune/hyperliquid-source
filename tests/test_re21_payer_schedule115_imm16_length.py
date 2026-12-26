"""Regression: immediate size follows effective operand size (66 vs REX.W).

Intel: a 66 operand-size prefix makes the 0x81/0xc7/0xf7 immediate imm16,
but REX.W overrides 66 and the immediate is imm32 again.  Reading the
wrong width desynchronises the instruction stream.
"""
import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re21_payer_schedule115 as target  # noqa: E402

class Imm16LengthTests(unittest.TestCase):
    def test_immediate_width(self):
        for text, length, imm in (
        ('6681c13412', 5, 4660),
        ('66c7c13412', 5, 4660),
        ('66f7c13412', 5, 4660),
        ('664881c1ffffffff', 8, -1),
        ):
            form = target.decode(bytes.fromhex(text) + b"\x90" * 16, 0)
            self.assertEqual((form["len"], form["imm"]), (length, imm), text)

if __name__ == "__main__":
    unittest.main()
