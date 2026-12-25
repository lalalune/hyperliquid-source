import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re009_indexed_artifact_content_115 as target

class FakeImage(target.Image):
    def __init__(self, code, base=0x1000):
        self.base = base; self.code = bytes(code); self.cache = {}; self.icache = {}
    def read(self, va, n):
        off = va - self.base
        chunk = self.code[off:off + n] if 0 <= off < len(self.code) else b""
        return chunk + b"\x90" * (n - len(chunk))

class MovapsAlignTests(unittest.TestCase):
    """MOVAPS xmm, m128 / m128, xmm (0f 28 / 0f 29) fault (#GP) on a
    non-16-byte-aligned address (Intel SDM Vol. 2); this evaluator
    decoded them as movups, silently moving 16 unaligned bytes.
    MOVUPS (0f 10 / 0f 11) stays unaligned-tolerant."""
    def run_code(self, code, rax):
        img = FakeImage(code + b"\xc3")
        m = target.Machine(img, {})
        m.regs[0] = rax
        for i in range(64):
            m.mem[0x10000000 + i] = i
        m.run(img.base)
        return m
    def test_unaligned_movaps_load_and_store_fault(self):
        for code in (b"\x0f\x28\x00", b"\x0f\x29\x00"):
            with self.assertRaises(Exception):
                self.run_code(code, 0x10000001)
    def test_aligned_movaps_and_unaligned_movups_move(self):
        m = self.run_code(b"\x0f\x28\x00", 0x10000010)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16, 32)), "little"))
        m = self.run_code(b"\x0f\x10\x00", 0x10000001)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(1, 17)), "little"))
        m = self.run_code(b"\x0f\x11\x00", 0x10000001)
        self.assertEqual(bytes(m.mem[0x10000001 + i] for i in range(16)), bytes(16))

if __name__ == "__main__":
    unittest.main()
