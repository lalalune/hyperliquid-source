import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re010_action_variant_bytes_115 as target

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
    """MOVUPS xmm1, xmm0 (0f 11 c8, mod=3) is a valid register move;
    this evaluator crashed unpacking the register operand as a memory
    address. Memory stores still work."""
    def test_movups_store_register_form(self):
        m = self.step(b"\x0f\x11\xc8", 0x10001)  # movups xmm0, xmm1
        self.assertEqual(m.x[0], bytes(range(16)))
        self.assertEqual(m.stored, [])
    def test_movups_store_memory_form(self):
        m = self.step(b"\x0f\x11\x00", 0x10001)
        self.assertEqual(m.stored, [(0x10001, bytes(range(16)))])

if __name__ == "__main__":
    unittest.main()
