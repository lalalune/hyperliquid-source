"""Regression: immediate size follows effective operand size (66 vs REX.W).

Intel: a 66 operand-size prefix makes the 0x81/0xc7/accumulator immediate
imm16, but REX.W overrides 66 and the immediate is imm32 again.  Reading
the wrong width desynchronises the instruction stream.
"""
import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re015_abstraction_kind_codec_115 as target  # noqa: E402

class FakeImage(getattr(target, "Image", object)):
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\xc3" + b"\x90" * 16
        self.cache = {}
        self.reloc = {}
    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]

class Imm16LengthTests(unittest.TestCase):
    def test_immediate_width(self):
        for text, length, imm in (
        ('6648c7c1ffffffff', 8, 18446744073709551615),
        ('6648c703ffffffff', 8, 18446744073709551615),
        ('66c7c13412', 5, 4660),
        ('6681c13412', 5, 4660),
        ):
            img = FakeImage(bytes.fromhex(text))
            ins = target.decode(img, img.base)
            self.assertEqual((ins.length, ins.imm), (length, imm), text)

if __name__ == "__main__":
    unittest.main()
