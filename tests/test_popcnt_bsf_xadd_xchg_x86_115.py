import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RAX, RCX = 0, 1


class PopcntBsfXaddXchgTests(unittest.TestCase):
    def step(self, raw, rax=0, rcx=0):
        machine = x86_115.Machine(None)
        machine.regs[RAX] = rax
        machine.regs[RCX] = rcx
        machine.step(x86_115.decode(window(raw), 0))
        return machine

    def test_decode_names_sizes_widths(self):
        cases = (
            ([0xF3, 0x48, 0x0F, 0xB8, 0xC1], "popcnt", 5, 8),
            ([0x48, 0x0F, 0xBC, 0xC1], "bsf", 4, 8),
            ([0xF3, 0x48, 0x0F, 0xBC, 0xC1], "tzcnt", 5, 8),
            ([0x0F, 0xC0, 0xC1], "xadd", 3, 1),
            ([0x48, 0x0F, 0xC1, 0xC1], "xadd", 4, 8),
            ([0x86, 0xC1], "xchg", 2, 1),
            ([0x48, 0x87, 0xC1], "xchg", 3, 8),
        )
        for raw, op, size, width in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width), (op, size, width))

    def test_popcnt_counts_and_clears_flags(self):
        machine = self.step([0xF3, 0x48, 0x0F, 0xB8, 0xC1],
                            rax=0xDEADBEEF, rcx=0xF0F0F0F0F0F0F0F0)
        self.assertEqual(machine.regs[RAX], 32)
        self.assertFalse(machine.zf or machine.cf or machine.of
                         or machine.sf or machine.pf)
        machine = self.step([0xF3, 0x0F, 0xB8, 0xC1], rcx=0)
        self.assertEqual(machine.regs[RAX], 0)
        self.assertTrue(machine.zf)

    def test_bsf_lowest_set_bit_and_zero_halts(self):
        machine = self.step([0x48, 0x0F, 0xBC, 0xC1], rcx=0x8000)
        self.assertEqual(machine.regs[RAX], 15)
        self.assertFalse(machine.zf)
        with self.assertRaises(x86_115.Halt):
            self.step([0x48, 0x0F, 0xBC, 0xC1], rcx=0)

    def test_xadd_exchanges_old_dest_and_sets_add_flags(self):
        # xadd rcx, rax: rcx = 0xFF + 2 wraps to 1 with CF; rax = old rcx.
        machine = self.step([0x48, 0x0F, 0xC1, 0xC1],
                            rax=2, rcx=0xFFFFFFFFFFFFFFFF)
        self.assertEqual(machine.regs[RCX], 1)
        self.assertEqual(machine.regs[RAX], 0xFFFFFFFFFFFFFFFF)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)

    def test_xadd_byte_preserves_upper_bytes(self):
        machine = self.step([0x0F, 0xC0, 0xC1],
                            rax=0x1122334455667702, rcx=0xAABBCCDDEEFF0010)
        self.assertEqual(machine.regs[RCX], 0xAABBCCDDEEFF0012)
        self.assertEqual(machine.regs[RAX], 0x1122334455667710)

    def test_xchg_byte_preserves_upper_bytes(self):
        machine = self.step([0x86, 0xC8],
                            rax=0x1122334455667788, rcx=0xAABBCCDDEEFF0011)
        self.assertEqual(machine.regs[RAX], 0x1122334455667711)
        self.assertEqual(machine.regs[RCX], 0xAABBCCDDEEFF0088)


if __name__ == "__main__":
    unittest.main()
