import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re010_action_msgpack_number_identifier_115 as target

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
    """BSWAP r16 (66 0f c8+rd) has an undefined result (Intel SDM
    Vol. 2); this evaluator modelled it as a defined byte swap /
    32-bit bswap. It must be refused; BSWAP r32/r64 still work."""
    def test_bswap_r16_refused(self):
        with self.assertRaises(Exception):
            self.step(b"\x66\x0f\xc8", 0x1122334455667788)
    def test_bswap_r32_r64_work(self):
        m = self.step(b"\x0f\xc8", 0x1122334455667788)
        self.assertEqual(m.r[0], 0x88776655)
        m = self.step(b"\x48\x0f\xc8", 0x1122334455667788)
        self.assertEqual(m.r[0], 0x8877665544332211)
        # REX.W wins over 66h: 66 48 0f c8 is the 64-bit form
        m = self.step(b"\x66\x48\x0f\xc8", 0x1122334455667788)
        self.assertEqual(m.r[0], 0x8877665544332211)

if __name__ == "__main__":
    unittest.main()
