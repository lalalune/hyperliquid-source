"""CBW/CWDE/CDQE (98) and CWD/CDQ/CQO (99) in the decimal-scaled and
order-value interpreters (#115). Both decode 98/99 (PLAIN_ONE) but
their step() fell through to "not modelled"."""
import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as dec
import order_value_gate_115 as ordv

BASE = 0x1000

class FakeImage:
    def __init__(self, mod, code):
        self.mod = mod
        self.data = bytes(code) + bytes(16)
    def fetch(self, va):
        return self.mod.decode(self.data, va - BASE, va)

def run_dec(code, rax=0, rdx=0):
    m = dec.Machine.__new__(dec.Machine)
    m.image = FakeImage(dec, code)
    m.regs = [0] * 16; m.known = [dec.U64] * 16
    m.mem = {}; m.xmm = [None] * 16
    m.flags = [True, False, True, False, True]
    m.pc = BASE; m.notes = 0; m.seen = set(); m.steps = 0
    m.regs[0] = rax; m.regs[2] = rdx
    m.step()
    assert m.flags == [True, False, True, False, True]
    return m.regs[0], m.regs[2]

def run_ord(code, rax=0, rdx=0):
    m = ordv.Machine.__new__(ordv.Machine)
    m.image = FakeImage(ordv, code)
    m.regs = [None] * 16; m.low8 = {}
    m.mem = {}; m.tags = {}; m.regions = []; m.xmm = {}
    m.flags = None; m.stubs = {}; m.stop_at = set(); m.pc = BASE
    m.regs[0] = ordv.const(rax); m.regs[2] = ordv.const(rdx)
    m.step()
    return m.regs[0].v, m.regs[2].v

RUNNERS = (run_dec, run_ord)

class CbwCwdTest(unittest.TestCase):
    def test_cbw_cwde_cdqe(self):
        for run in RUNNERS:
            self.assertEqual(run(b"\x66\x98", rax=0x1122334455667780)[0], 0x112233445566FF80)
            self.assertEqual(run(b"\x66\x98", rax=0x112233445566777F)[0], 0x112233445566007F)
            self.assertEqual(run(b"\x98", rax=0x1122334455668000)[0], 0xFFFF8000)
            self.assertEqual(run(b"\x98", rax=0x1122334455667FFF)[0], 0x00007FFF)
            self.assertEqual(run(b"\x48\x98", rax=0x1122334480000000)[0], 0xFFFFFFFF80000000)
            self.assertEqual(run(b"\x66\x48\x98", rax=0x112233447FFFFFFF)[0], 0x000000007FFFFFFF)
    def test_cwd_cdq_cqo(self):
        for run in RUNNERS:
            self.assertEqual(run(b"\x66\x99", rax=0x8000, rdx=0x1122334455667788),
                             (0x8000, 0x112233445566FFFF))
            self.assertEqual(run(b"\x66\x99", rax=0x7FFF, rdx=0x1122334455667788),
                             (0x7FFF, 0x1122334455660000))
            self.assertEqual(run(b"\x99", rax=0x80000000, rdx=0x1122334455667788)[1], 0xFFFFFFFF)
            self.assertEqual(run(b"\x99", rax=0x7FFFFFFF, rdx=0x1122334455667788)[1], 0)
            self.assertEqual(run(b"\x48\x99", rax=0x8000000000000000)[1], 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(run(b"\x66\x48\x99", rax=0x7FFFFFFFFFFFFFFF)[1], 0)

if __name__ == "__main__":
    unittest.main()
