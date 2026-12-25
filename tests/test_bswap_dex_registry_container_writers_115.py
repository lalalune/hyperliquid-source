import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import dex_registry_container_writers_115 as target

class T(unittest.TestCase):
    """BSWAP r16 (66 0f c8+rd) has an undefined result (Intel SDM
    Vol. 2); this evaluator modelled it as a defined byte swap.
    It must be refused; BSWAP r32/r64 still work."""

    def run_code(self, code, rax=0x1122334455667788):
        buf = bytes(code) + b"\xc3" + b"\x90" * 16
        class Img:
            cache = {}
            reloc = {}
            def read(self, va, n):
                return buf[va - 0x1000:va - 0x1000 + n]
        m = target.Machine.__new__(target.Machine)
        m.image, m.real, m.stubs, m.slots, m.cover = Img(), set(), {}, {}, set()
        m.regs = [0] * 16; m.regs[0] = rax; m.xmm = [0] * 16; m.mem = {}
        m.zf = m.cf = m.sf = m.of = m.pf = False
        m.log, m.steps, m.sizes = [], 0, {}
        m.run(0x1000)
        return m
    def test_bswap_r16_refused(self):
        with self.assertRaises(Exception):
            self.run_code(b"\x66\x0f\xc8")
    def test_bswap_r32_r64_work(self):
        self.assertEqual(self.run_code(b"\x0f\xc8").regs[0], 0x88776655)
        self.assertEqual(self.run_code(b"\x48\x0f\xc8").regs[0], 0x8877665544332211)
        self.assertEqual(self.run_code(b"\x66\x48\x0f\xc8").regs[0], 0x8877665544332211)

if __name__ == "__main__":
    unittest.main()
