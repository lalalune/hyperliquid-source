import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re006_tif_codec_115 as target

class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base, self.code, self.cache = base, bytes(code) + b"\x90" * 16, {}
    def read(self, va, n):
        if self.base <= va < self.base + len(self.code):
            return self.code[va - self.base:va - self.base + n]
        return bytes((va + k) % 256 for k in range(n))

class T(unittest.TestCase):
    """PCMPEQB/PAND xmm, m128 (66 0f 74 / 66 0f db) fault (#GP) on a
    non-16-byte-aligned memory operand (Intel SDM Vol. 2, legacy SSE);
    this evaluator silently read 16 unaligned bytes. Register and
    aligned-memory forms still work."""
    def run_code(self, code, rax):
        img = FakeImg(code + b"\xc3")
        m = target.Machine(img, {})
        m.regs[0] = rax
        m.xmm[0] = int.from_bytes(bytes(range(16)), "little")
        m.xmm[1] = int.from_bytes(bytes(range(16)), "little")
        m.run(img.base)
        return m
    def test_unaligned_m128_faults(self):
        for code in (b"\x66\x0f\x74\x00", b"\x66\x0f\xdb\x00"):
            with self.assertRaises(Exception):
                self.run_code(code, 0x10001)
    def test_aligned_and_register_forms_work(self):
        m = self.run_code(b"\x66\x0f\x74\x00", 0x10000)
        self.assertEqual(m.xmm[0], (1 << 128) - 1)
        m = self.run_code(b"\x66\x0f\xdb\xc8", 0x10001)  # pand xmm1, xmm0
        self.assertEqual(m.xmm[1], int.from_bytes(bytes(range(16)), "little"))

if __name__ == "__main__":
    unittest.main()
