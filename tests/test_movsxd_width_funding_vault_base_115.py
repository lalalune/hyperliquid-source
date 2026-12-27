import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_rate115 as fund

class Stub:
    blob = b""
    def offset(self, va): raise fund.EvidenceError("stub")

def run(mod, code, regs):
    m = mod.Machine(Stub())
    for i, v in regs.items(): m.regs[i] = v
    row = mod.decode(lambda va, n: bytes(code).ljust(16, b"\x90")[va:va+n], 0)
    m.step(row)
    return m

class MovsxdWidthTests(unittest.TestCase):
    def check(self, code, regs, want):
        for mod in (fund,):
            self.assertEqual(run(mod, code, regs).regs[0], want, mod.__name__)
    def test_plain_movsxd_r32_zero_extends(self):
        # 63 c1 movsxd eax, ecx: 32-bit identity, upper cleared
        self.check([0x63, 0xc1], {0: 0xAAAAAAAAAAAAAAAA, 1: 0xFFFFFFFF80000000}, 0x80000000)
    def test_movsxd_r16_preserves_upper(self):
        # 66 63 c1 movsxd ax, cx
        self.check([0x66, 0x63, 0xc1], {0: 0xAAAAAAAAAAAA0000, 1: 0x1234567880008001}, 0xAAAAAAAAAAAA8001)
    def test_rexw_movsxd_sign_extends_control(self):
        self.check([0x48, 0x63, 0xc1], {1: 0x80000000}, 0xFFFFFFFF80000000)
    def test_rexw_wins_over_66_control(self):
        self.check([0x66, 0x48, 0x63, 0xc1], {1: 0x80000000}, 0xFFFFFFFF80000000)

if __name__ == "__main__":
    unittest.main()
