import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import risk_position_family115 as fam
import risk_position_ratio115 as ratio
import vault_amount_helper115 as amt

class Stub:
    blob = b""
    def offset(self, va): raise fam.EvidenceError("stub")

def run(mod, code, regs):
    m = mod.Machine(Stub())
    m.regs[mod.RSP] = mod.STACK_TOP - 0x100
    for i, v in regs.items(): m.regs[i] = v
    row = mod.decode(lambda va, n: bytes(code).ljust(16, b"\x90")[va:va+n], 0)
    m.step(row)
    return m

MODS = (fam, ratio, amt)
class PushPopR16Tests(unittest.TestCase):
    def test_push_r16_two_byte_slot(self):
        for mod in MODS:
            m = run(mod, [0x66, 0x50], {0: 0x1122334455667788})  # push ax
            self.assertEqual(m.regs[mod.RSP], mod.STACK_TOP - 0x102, mod.__name__)
            self.assertEqual(m.memory.read(m.regs[mod.RSP], 2), 0x7788, mod.__name__)
    def test_pop_r16_two_byte_slot(self):
        for mod in MODS:
            m = mod.Machine(Stub())
            m.regs[mod.RSP] = mod.STACK_TOP - 0x100
            m.memory.write(m.regs[mod.RSP], 2, 0xBEEF)
            m.regs[0] = 0xAAAAAAAAAAAA0000
            row = mod.decode(lambda va, n: bytes([0x66, 0x58]).ljust(16, b"\x90")[va:va+n], 0)
            m.step(row)  # pop ax
            self.assertEqual(m.regs[0], 0xAAAAAAAAAAAABEEF, mod.__name__)
            self.assertEqual(m.regs[mod.RSP], mod.STACK_TOP - 0xFE, mod.__name__)
    def test_push_pop_r64_control(self):
        for mod in MODS:
            m = run(mod, [0x50], {0: 0x1122334455667788})
            self.assertEqual(m.regs[mod.RSP], mod.STACK_TOP - 0x108, mod.__name__)
            self.assertEqual(m.memory.read(m.regs[mod.RSP], 8), 0x1122334455667788, mod.__name__)
    def test_rexw_wins_over_66_control(self):
        for mod in MODS:
            m = run(mod, [0x66, 0x48, 0x50], {0: 0x1122334455667788})  # push rax
            self.assertEqual(m.regs[mod.RSP], mod.STACK_TOP - 0x108, mod.__name__)

if __name__ == "__main__":
    unittest.main()
