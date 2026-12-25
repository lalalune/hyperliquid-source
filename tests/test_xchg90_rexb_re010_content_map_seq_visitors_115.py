import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re010_content_map_seq_visitors_115 as target  # noqa: E402

class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]

class Re010Xchg90RexBTests(unittest.TestCase):
    def make_machine(self, code, rax, r8):
        m = target.Machine.__new__(target.Machine)
        m.img = FakeImage(code)
        m.r = [0] * 16
        m.xmm = [0] * 16
        m.mem = {}
        m.stubs = {}
        m.cf = m.zf = m.sf = m.of = m.pf = False
        m.cache = {}
        m.r[0] = rax
        m.r[8] = r8
        return m

    def test_rex_b_90_executes_xchg_r8_rax(self):
        m = self.make_machine(b"\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        ins = target.decode(m.img, m.img.base)
        self.assertEqual(ins.op, "xchg")
        m.step(ins, m.img.base + ins.size)
        self.assertEqual(m.r[0], 0x0000_0000_CCCC_DDDD)
        self.assertEqual(m.r[8], 0x0000_0000_AAAA_BBBB)

        m2 = self.make_machine(b"\x49\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        ins2 = target.decode(m2.img, m2.img.base)
        m2.step(ins2, m2.img.base + ins2.size)
        self.assertEqual(m2.r[0], 0x3333_4444_CCCC_DDDD)
        self.assertEqual(m2.r[8], 0x1111_2222_AAAA_BBBB)

        m3 = self.make_machine(b"\x66\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        ins3 = target.decode(m3.img, m3.img.base)
        m3.step(ins3, m3.img.base + ins3.size)
        self.assertEqual(m3.r[0], 0x1111_2222_AAAA_DDDD)
        self.assertEqual(m3.r[8], 0x3333_4444_CCCC_BBBB)

        m4 = self.make_machine(b"\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        ins4 = target.decode(m4.img, m4.img.base)
        self.assertEqual(ins4.op, "nop")

if __name__ == "__main__":
    unittest.main()
