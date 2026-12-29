import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RAX, RCX, RBX, RSI, RDI = 0, 1, 3, 6, 7
GARBAGE = 0xDEAD000000000000


class Addr32StringXlatTests(unittest.TestCase):
    def machine(self, raw, regs=None):
        machine = x86_115.Machine(None)
        for reg, value in (regs or {}).items():
            machine.regs[reg] = value
        return machine, x86_115.decode(window(raw), 0)

    def test_decode_addr32_forms_and_scope(self):
        cases = (
            ([0x67, 0xA4], "movs", 2, 1, 1, 0),
            ([0xF3, 0x67, 0xA4], "movs", 3, 1, 1, 1),
            ([0x67, 0xF3, 0x48, 0xA5], "movs", 4, 8, 1, 1),
            ([0x67, 0xD7], "xlat", 2, 1, 1, None),
            ([0xA4], "movs", 1, 1, 0, 0),
            ([0xD7], "xlat", 1, 1, 0, None),
        )
        for raw, op, size, width, cc, target in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width, row.cc, row.target),
                             (op, size, width, cc, target), raw)
        # 32-bit ModRM addressing is not modeled and stays refused.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x67, 0x89, 0xD8]), 0)

    def test_rep_movsb_ecx_zero_is_noop_despite_rcx_upper(self):
        regs = {RCX: 1 << 32, RSI: GARBAGE | 0x1000, RDI: GARBAGE | 0x2000}
        machine, row = self.machine([0xF3, 0x67, 0xA4], regs)
        machine.step(row)
        self.assertEqual([machine.regs[r] for r in (RCX, RSI, RDI)],
                         [regs[r] for r in (RCX, RSI, RDI)])

    def test_lodsb_and_xlat_truncate_address(self):
        machine, row = self.machine([0x67, 0xAC],
                                    {RAX: 0x1234, RSI: GARBAGE | 0x1000})
        machine.memory.statics[0x1000] = 0xAB
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0x12AB)
        self.assertEqual(machine.regs[RSI], 0x1001)
        machine, row = self.machine([0x67, 0xD7],
                                    {RAX: 0x1210, RBX: GARBAGE | 0xFF0})
        machine.memory.statics[0x1000] = 0x5A
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0x125A)
        self.assertEqual(machine.regs[RBX], GARBAGE | 0xFF0)

    def test_rep_stosb_counts_ecx_and_zero_extends_edi(self):
        machine, row = self.machine(
            [0xF3, 0x67, 0xAA],
            {RAX: 0x41, RCX: (1 << 32) | 3, RDI: GARBAGE | x86_115.OVERLAY_LOW})
        machine.memory.overlay = bytearray(0x60)
        machine.step(row)
        self.assertEqual(bytes(machine.memory.overlay[:3]), b"AAA")
        self.assertEqual(machine.regs[RCX], 0)
        self.assertEqual(machine.regs[RDI], x86_115.OVERLAY_LOW + 3)

    def test_lodsb_df_wraps_esi(self):
        machine, row = self.machine([0x67, 0xAC], {RAX: 0, RSI: 1 << 32})
        machine.memory.statics[0] = 0x77
        machine.df = True
        machine.step(row)
        self.assertEqual(machine.regs[RAX] & 0xFF, 0x77)
        self.assertEqual(machine.regs[RSI], 0xFFFFFFFF)

    def test_cmpsb_addr32_flags_and_pointers(self):
        machine, row = self.machine([0x67, 0xA6],
                                    {RSI: GARBAGE | 0x2000, RDI: GARBAGE | 0x3000})
        machine.memory.statics[0x2000] = 5
        machine.memory.statics[0x3000] = 5
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertEqual((machine.regs[RSI], machine.regs[RDI]), (0x2001, 0x3001))


if __name__ == "__main__":
    unittest.main()
