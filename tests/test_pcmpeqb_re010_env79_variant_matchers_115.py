import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re010_env79_variant_matchers_115 as target

class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
    def read(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]

class T(unittest.TestCase):
    def step(self, code, rax=0x10000):
        img = FakeImg(code)
        ins = target.decode(img, img.base)
        m = target.Machine.__new__(target.Machine)
        m.r = [0] * 16; m.r[0] = rax
        m.x = [bytes(range(16))] * 16
        m.flags = {"z": 0, "s": 0, "c": 0, "o": 0, "p": 0}
        m.stored = []
        m.load = lambda a, n: bytes(range(a % 256, a % 256 + n))
        m.store = lambda a, d: m.stored.append((a, bytes(d)))
        m.step(ins, img.base + ins.size)
        return m
    """PCMPEQB/PAND xmm, m128 (66 0f 74 / 66 0f db) fault (#GP) on a
    non-16-byte-aligned memory operand (Intel SDM Vol. 2, legacy SSE);
    this evaluator silently read 16 unaligned bytes. Register and
    aligned-memory forms still work, as does unaligned MOVDQU."""
    def test_unaligned_m128_faults(self):
        for code in (b"\x66\x0f\x74\x00", b"\x66\x0f\xdb\x00"):
            with self.assertRaises(Exception):
                self.step(code, 0x10001)
    def test_aligned_and_register_forms_work(self):
        m = self.step(b"\x66\x0f\x74\x00", 0x10000)
        self.assertEqual(m.x[0], b"\xff" * 16)
        m = self.step(b"\x66\x0f\xdb\xc8", 0x10001)  # pand xmm1, xmm0
        self.assertEqual(m.x[1], bytes(range(16)))

if __name__ == "__main__":
    unittest.main()
