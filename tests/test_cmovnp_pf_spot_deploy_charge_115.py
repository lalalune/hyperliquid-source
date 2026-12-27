import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu
import spot_deploy_charge_115 as mod

class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)
    def fetch(self, va):
        return cpu.decode(self.data, va, va)
    def read_only(self, va):
        return None

def machine(raw, regs):
    m = mod.FloatMachine(StubImage(raw))
    for r, v in regs.items(): m.set_reg(r, v)
    return m

class CmovnpPfTests(unittest.TestCase):
    def test_cmovnp_after_cmp_pf_set_not_taken(self):
        # cmp eax, eax (39 c0): result 0, PF=1; cmovnp eax, ecx (0f 4b c1) not taken
        m = machine([0x39, 0xc0, 0x0f, 0x4b, 0xc1], {cpu.RAX: 5, cpu.RCX: 7})
        m.step(); m.step()
        self.assertEqual(m.get(cpu.RAX, 32), 5)
    def test_cmovnp_after_cmp_pf_clear_taken(self):
        # cmp eax, ecx (39 c8) eax=1 ecx=0: result 1, PF=0; cmovnp eax, edx taken
        m = machine([0x39, 0xc8, 0x0f, 0x4b, 0xc2], {cpu.RAX: 1, cpu.RCX: 0, cpu.RDX: 9})
        m.step(); m.step()
        self.assertEqual(m.get(cpu.RAX, 32), 9)
    def test_cmovnp_unknown_pf_is_unknown(self):
        m = machine([0x0f, 0x4b, 0xc1], {cpu.RAX: 5, cpu.RCX: 7})
        m.step()
        self.assertIsNone(m.get(cpu.RAX, 32))

if __name__ == "__main__":
    unittest.main()
