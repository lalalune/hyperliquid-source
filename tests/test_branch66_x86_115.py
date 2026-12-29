import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

VA = 0x12340000


def dec(raw, va=VA):
    data = bytes(raw) + bytes(32)
    return x86_115.decode(lambda a, n: data[a - va:a - va + n] if a >= va else data[:n], va)


class Branch66Tests(unittest.TestCase):
    def test_rel8_target_truncates_to_16_bits(self):
        self.assertEqual(dec([0x66, 0xEB, 0x00]).target, 0x0003)
        self.assertEqual(dec([0x66, 0x74, 0x00]).target, 0x0003)
        self.assertEqual(dec([0x66, 0xEB, 0xFE]).target, 0x0001)
        # Controls: plain and REX.W forms keep the full RIP.
        self.assertEqual(dec([0xEB, 0x00]).target, VA + 2)
        self.assertEqual(dec([0x66, 0x48, 0xEB, 0x00]).target, VA + 4)

    def test_near_branch_is_rel16_not_rel32(self):
        for raw, size, target in (
            ([0x66, 0xE9, 0x00, 0x00], 4, 0x0004),        # jmpw +0
            ([0x66, 0xE9, 0xFC, 0xFF], 4, 0x0000),        # jmpw -4
            ([0x66, 0x0F, 0x84, 0x00, 0x00], 5, 0x0005),  # je rel16
            ([0x66, 0xE8, 0x00, 0x00], 4, 0x0004),        # callw +0
        ):
            ins = dec(raw)
            self.assertEqual(ins.size, size, raw)
            self.assertEqual(ins.target, target, raw)
        # Controls keep rel32.
        self.assertEqual(dec([0xE9, 0, 0, 0, 0]).target, VA + 5)
        self.assertEqual(dec([0x66, 0x48, 0xE9, 0, 0, 0, 0]).size, 7)
        self.assertEqual(dec([0x66, 0x48, 0xE9, 0, 0, 0, 0]).target, VA + 7)

    def test_callw_pushes_16_bit_return_and_retw_pops_it(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
        rsp = m.regs[x86_115.RSP]
        m.real = frozenset({0x0004, VA + 5})
        # callw at VA: return address VA+4 truncates to 0x0004, RSP -= 2.
        self.assertEqual(m.step(dec([0x66, 0xE8, 0x00, 0x00])), 0x0004)
        self.assertEqual(m.regs[x86_115.RSP], rsp - 2)
        self.assertEqual(m.memory.read(rsp - 2, 2), 0x0004)
        # retw pops the 16-bit return address, RSP += 2.
        self.assertEqual(m.step(dec([0x66, 0xC3], va=0x0004)), 0x0004)
        self.assertEqual(m.regs[x86_115.RSP], rsp)
        # Plain call/ret keep the 64-bit stack slot.
        self.assertEqual(m.step(dec([0xE8, 0, 0, 0, 0])), VA + 5)
        self.assertEqual(m.regs[x86_115.RSP], rsp - 8)
        self.assertEqual(m.step(dec([0xC3], va=VA + 5)), VA + 5)
        self.assertEqual(m.regs[x86_115.RSP], rsp)

    def test_indirect_66_truncates_target(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x12345678
        m.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
        # jmpw ax (66 FF E0)
        self.assertEqual(m.step(dec([0x66, 0xFF, 0xE0])), 0x5678)


if __name__ == "__main__":
    unittest.main()
