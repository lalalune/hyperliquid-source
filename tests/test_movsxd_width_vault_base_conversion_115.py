import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_base_conversion115 as vault

class Stub:
    blob = b""
    def offset(self, va): raise vault.EvidenceError("stub")

def run(code, regs):
    m = vault.Machine(Stub())
    for i, v in regs.items(): m.regs[i] = v
    row = vault.decode(lambda va, n: bytes(code).ljust(16, b"\x90")[va:va+n], 0)
    m.step(row)
    return m

class MovsxdWidthTests(unittest.TestCase):
    def test_plain_movsxd_r32_zero_extends(self):
        m = run([0x63, 0xc1], {0: 0xAAAAAAAAAAAAAAAA, 1: 0xFFFFFFFF80000000})
        self.assertEqual(m.regs[0], 0x80000000)
    def test_movsxd_r16_preserves_upper(self):
        m = run([0x66, 0x63, 0xc1], {0: 0xAAAAAAAAAAAA0000, 1: 0x1234567880008001})
        self.assertEqual(m.regs[0], 0xAAAAAAAAAAAA8001)
    def test_rexw_movsxd_sign_extends_control(self):
        m = run([0x48, 0x63, 0xc1], {1: 0x80000000})
        self.assertEqual(m.regs[0], 0xFFFFFFFF80000000)
    def test_rexw_wins_over_66_control(self):
        m = run([0x66, 0x48, 0x63, 0xc1], {1: 0x80000000})
        self.assertEqual(m.regs[0], 0xFFFFFFFF80000000)

if __name__ == "__main__":
    unittest.main()
