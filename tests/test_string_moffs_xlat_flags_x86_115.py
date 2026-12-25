import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RAX, RCX, RBX, RSI, RDI = 0, 1, 3, 6, 7
HEAP = x86_115.HEAP_BASE


class StringMoffsXlatFlagsTests(unittest.TestCase):
    def machine(self, raw, regs=None):
        machine = x86_115.Machine(None)
        for reg, value in (regs or {}).items():
            machine.regs[reg] = value
        return machine, x86_115.decode(window(raw), 0)

    def step(self, raw, regs=None):
        machine, row = self.machine(raw, regs)
        return machine, machine.step(row)

    def test_decode_names_sizes_widths_repeat_modes(self):
        cases = (
            ([0xA4], "movs", 1, 1, 0),
            ([0xF3, 0xA4], "movs", 2, 1, 1),
            ([0xF3, 0x48, 0xA5], "movs", 3, 8, 1),
            ([0x66, 0xA5], "movs", 2, 2, 0),
            ([0xA6], "cmps", 1, 1, 0),
            ([0xF3, 0xA7], "cmps", 2, 4, 1),
            ([0xF2, 0xA6], "cmps", 2, 1, 2),
            ([0xAA], "stos", 1, 1, 0),
            ([0xF3, 0x48, 0xAB], "stos", 3, 8, 1),
            ([0xAC], "lods", 1, 1, 0),
            ([0x48, 0xAD], "lods", 2, 8, 0),
            ([0xAE], "scas", 1, 1, 0),
            ([0xF2, 0xAF], "scas", 2, 4, 2),
            ([0xD7], "xlat", 1, 1, None),
            ([0xF8], "clc", 1, 1, None),
            ([0xF9], "stc", 1, 1, None),
            ([0xF5], "cmc", 1, 1, None),
            ([0xFC], "cld", 1, 1, None),
            ([0xFD], "std", 1, 1, None),
        )
        for raw, op, size, width, target in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width, row.target),
                             (op, size, width, target), raw)
        # REPNE is only defined for cmps/scas.
        for raw in ([0xF2, 0xA4], [0xF2, 0xAA], [0xF2, 0xAC]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)

    def test_carry_and_direction_flag_ops(self):
        machine, _ = self.step([0xF9])
        self.assertTrue(machine.cf)
        machine.step(x86_115.decode(window([0xF5]), 0))
        self.assertFalse(machine.cf)
        machine.step(x86_115.decode(window([0xF5]), 0))
        self.assertTrue(machine.cf)
        machine.step(x86_115.decode(window([0xF8]), 0))
        self.assertFalse(machine.cf)
        # clc/stc supply a known CF even after an unmodeled flag writer.
        machine.unsupported_flags.add("cf")
        machine.step(x86_115.decode(window([0xF9]), 0))
        self.assertNotIn("cf", machine.unsupported_flags)
        # cmc reads CF, so an unmodeled CF halts instead of guessing.
        machine.unsupported_flags.add("cf")
        with self.assertRaises(x86_115.Halt):
            machine.step(x86_115.decode(window([0xF5]), 0))
        self.assertFalse(machine.df)
        machine.step(x86_115.decode(window([0xFD]), 0))
        self.assertTrue(machine.df)
        machine.step(x86_115.decode(window([0xFC]), 0))
        self.assertFalse(machine.df)

    def test_moffs_load_and_store_widths(self):
        addr = HEAP + 0x40
        raw = [0x48, 0xA1] + list(addr.to_bytes(8, "little"))
        machine, row = self.machine(raw)
        self.assertEqual((row.op, row.size, row.width), ("mov", 10, 8))
        machine.memory.write(addr, 8, 0x1122334455667788)
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0x1122334455667788)
        # Byte form touches AL only; the address is still moffs64.
        machine, row = self.machine([0xA0] + list(addr.to_bytes(8, "little")),
                                    {RAX: 0xAABBCCDDEEFF0011})
        machine.memory.write(addr, 1, 0x5A)
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0xAABBCCDDEEFF005A)
        # Store forms write RAX/AL to the absolute address.
        machine, row = self.machine([0x48, 0xA3] + list(addr.to_bytes(8, "little")),
                                    {RAX: 0x0102030405060708})
        machine.step(row)
        self.assertEqual(machine.memory.read(addr, 8), 0x0102030405060708)
        machine, row = self.machine([0xA2] + list(addr.to_bytes(8, "little")),
                                    {RAX: 0x1234})
        machine.memory.write(addr, 2, 0xFFFF)
        machine.step(row)
        self.assertEqual(machine.memory.read(addr, 2), 0xFF34)

    def test_xlat_uses_unsigned_al_offset_from_rbx(self):
        machine, _ = self.machine([0xD7], {RAX: 0x1122334455667780,
                                           RBX: HEAP})
        machine.memory.write(HEAP + 0x80, 1, 0x42)
        machine.step(x86_115.decode(window([0xD7]), 0))
        self.assertEqual(machine.regs[RAX], 0x1122334455667742)

    def test_rep_movsb_forward_and_rcx_zero_noop(self):
        src, dst = HEAP + 0x100, HEAP + 0x200
        machine, row = self.machine([0xF3, 0xA4],
                                    {RSI: src, RDI: dst, RCX: 4})
        machine.memory.put_bytes(src, b"abcd")
        machine.memory.put_bytes(dst, b"....")
        machine.step(row)
        self.assertEqual(machine.memory.bytes_at(dst, 4), b"abcd")
        self.assertEqual((machine.regs[RSI], machine.regs[RDI],
                          machine.regs[RCX]), (src + 4, dst + 4, 0))
        # RCX == 0 up front copies nothing and moves no pointer.
        machine, row = self.machine([0xF3, 0xA4],
                                    {RSI: src, RDI: dst, RCX: 0})
        machine.memory.put_bytes(src, b"wxyz")
        machine.memory.put_bytes(dst, b"....")
        machine.step(row)
        self.assertEqual(machine.memory.bytes_at(dst, 4), b"....")
        self.assertEqual((machine.regs[RSI], machine.regs[RDI]), (src, dst))

    def test_std_rep_movsb_copies_backwards(self):
        src, dst = HEAP + 0x103, HEAP + 0x203
        machine, _ = self.machine([0xFD], {RSI: src, RDI: dst, RCX: 4})
        machine.memory.put_bytes(HEAP + 0x100, b"abcd")
        machine.memory.put_bytes(HEAP + 0x200, b"....")
        machine.step(x86_115.decode(window([0xFD]), 0))
        machine.step(x86_115.decode(window([0xF3, 0xA4]), 0))
        self.assertEqual(machine.memory.bytes_at(HEAP + 0x200, 4), b"abcd")
        self.assertEqual((machine.regs[RSI], machine.regs[RDI]),
                         (HEAP + 0xFF, HEAP + 0x1FF))

    def test_rep_stosq_and_lodsb(self):
        dst = HEAP + 0x300
        machine, row = self.machine([0xF3, 0x48, 0xAB],
                                    {RDI: dst, RCX: 3,
                                     RAX: 0x0102030405060708})
        machine.step(row)
        for i in range(3):
            self.assertEqual(machine.memory.read(dst + 8 * i, 8),
                             0x0102030405060708)
        self.assertEqual((machine.regs[RDI], machine.regs[RCX]),
                         (dst + 24, 0))
        machine, row = self.machine([0xAC], {RSI: dst, RAX: 0xFF00})
        machine.memory.write(dst, 1, 0x7E)
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0xFF7E)
        self.assertEqual(machine.regs[RSI], dst + 1)

    def test_repe_cmpsb_stops_at_first_mismatch(self):
        src, dst = HEAP + 0x400, HEAP + 0x500
        machine, row = self.machine([0xF3, 0xA6],
                                    {RSI: src, RDI: dst, RCX: 5})
        machine.memory.put_bytes(src, b"abcde")
        machine.memory.put_bytes(dst, b"abXde")
        machine.step(row)
        # Three elements compared (a, b, then c vs X): pointers past
        # the mismatch, RCX decremented per element, ZF clear.
        self.assertEqual((machine.regs[RSI], machine.regs[RDI],
                          machine.regs[RCX]), (src + 3, dst + 3, 2))
        self.assertFalse(machine.zf)
        self.assertFalse(machine.cf)  # 'c' - 'X' does not borrow

    def test_repne_scasb_stops_at_match_and_zero_count_keeps_flags(self):
        dst = HEAP + 0x600
        machine, row = self.machine([0xF2, 0xAE],
                                    {RDI: dst, RCX: 6, RAX: 0x39})
        machine.memory.put_bytes(dst, b"012345")
        machine.step(row)
        # '9' is absent: all six scanned, ZF clear at the end.
        self.assertEqual((machine.regs[RDI], machine.regs[RCX]),
                         (dst + 6, 0))
        self.assertFalse(machine.zf)
        machine, row = self.machine([0xF2, 0xAE],
                                    {RDI: dst, RCX: 6, RAX: 0x33})
        machine.memory.put_bytes(dst, b"012345")
        machine.step(row)
        # '3' matches at index 3: stop right after it with ZF set.
        self.assertEqual((machine.regs[RDI], machine.regs[RCX]),
                         (dst + 4, 2))
        self.assertTrue(machine.zf)
        # RCX == 0 up front leaves flags exactly as they were.
        machine, row = self.machine([0xF3, 0xA6],
                                    {RSI: dst, RDI: dst, RCX: 0})
        machine.zf = True
        machine.cf = True
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.cf)


if __name__ == "__main__":
    unittest.main()
