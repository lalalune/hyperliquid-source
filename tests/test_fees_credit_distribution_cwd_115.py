"""CWD/CDQ/CQO (99) in the fees credit distribution interpreter (#115).
CBW/CWDE/CDQE (98) were already decoded and executed; 99 was missing
from both decode_one and step, so cwd/cdq/cqo raised instead of
sign-filling DX/EDX/RDX from the accumulator."""
import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import fees_credit_distribution_115 as mod

BASE = 0x1000

def run(code, rax=0, rdx=0):
    ins = mod.decode_one(bytes(code) + bytes(16), 0, BASE)
    ret = mod.decode_one(b"\xc3" + bytes(16), 0, BASE + ins.size)
    m = mod.Machine(None, [ins, ret])
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.regs[0] = rax; m.regs[2] = rdx; m.regs[4] = 0x800000
    m.run(BASE)
    assert (m.cf, m.zf, m.sf, m.of, m.pf) == (True,) * 5
    return m.regs[0], m.regs[2]

class CwdTest(unittest.TestCase):
    def test_cwd_cdq_cqo(self):
        self.assertEqual(run(b"\x66\x99", rax=0x8000, rdx=0x1122334455667788),
                         (0x8000, 0x112233445566FFFF))
        self.assertEqual(run(b"\x66\x99", rax=0x7FFF, rdx=0x1122334455667788),
                         (0x7FFF, 0x1122334455660000))
        self.assertEqual(run(b"\x99", rax=0x80000000, rdx=0x1122334455667788)[1], 0xFFFFFFFF)
        self.assertEqual(run(b"\x99", rax=0x7FFFFFFF, rdx=0x1122334455667788)[1], 0)
        self.assertEqual(run(b"\x48\x99", rax=0x8000000000000000)[1], 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(run(b"\x66\x48\x99", rax=0x7FFFFFFFFFFFFFFF)[1], 0)
    def test_cbw_still_works(self):
        self.assertEqual(run(b"\x66\x98", rax=0x1122334455667780)[0], 0x112233445566FF80)
        self.assertEqual(run(b"\x48\x98", rax=0x1122334480000000)[0], 0xFFFFFFFF80000000)

if __name__ == "__main__":
    unittest.main()
