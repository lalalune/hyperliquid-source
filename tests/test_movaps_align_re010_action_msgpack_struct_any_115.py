import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re010_action_msgpack_struct_any_115 as target

class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
    def read(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]

class MovapsAlignTests(unittest.TestCase):
    """MOVAPS xmm, m128 / m128, xmm (0f 28 / 0f 29) fault (#GP) on a
    non-16-byte-aligned address (Intel SDM Vol. 2); this evaluator
    decoded them as movups, silently moving 16 unaligned bytes.
    MOVUPS (0f 10 / 0f 11) stays unaligned-tolerant."""
    def machine(self, code, rax):
        img = FakeImg(code)
        ins = target.decode(img, img.base)
        cls = getattr(target, 'Machine', None) or target.World
        m = cls.__new__(cls)
        m.r = [0] * 16; m.r[0] = rax
        m.x = [bytes(range(16))] * 16
        m.flags = {"z": 0, "s": 0, "c": 0, "o": 0, "p": 0}
        m.stored = []
        m.load = lambda a, n: bytes(range(a % 256, a % 256 + n))
        m.store = lambda a, d: m.stored.append((a, bytes(d)))
        return m, ins, img
    def step(self, code, rax):
        m, ins, img = self.machine(code, rax)
        m.step(ins, img.base + ins.size)
        return m
    def test_unaligned_movaps_load_and_store_fault(self):
        for code in (b"\x0f\x28\x00", b"\x0f\x29\x00"):
            with self.assertRaises(Exception):
                self.step(code, 0x10001)
    def test_aligned_movaps_and_unaligned_movups_move(self):
        m = self.step(b"\x0f\x28\x00", 0x10000)
        self.assertEqual(m.x[0], bytes(range(16)))
        m = self.step(b"\x0f\x10\x00", 0x10001)
        self.assertEqual(m.x[0], bytes(range(1, 17)))
        m = self.step(b"\x0f\x29\x00", 0x10000)
        self.assertEqual(m.stored, [(0x10000, bytes(range(16)))])
        m = self.step(b"\x0f\x11\x00", 0x10001)
        self.assertEqual(m.stored, [(0x10001, bytes(range(16)))])

if __name__ == "__main__":
    unittest.main()
