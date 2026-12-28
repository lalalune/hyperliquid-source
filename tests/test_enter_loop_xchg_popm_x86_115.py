import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RAX, RCX, RSP, RBP, R8, R15 = 0, 1, 4, 5, 8, 15
MASK64 = (1 << 64) - 1


class EnterLoopXchgPopmTests(unittest.TestCase):
    def machine(self, raw, regs=None, zf=False):
        machine = x86_115.Machine(None)
        for reg, value in (regs or {}).items():
            machine.regs[reg] = value
        machine.zf = zf
        return machine, x86_115.decode(window(raw), 0)

    def step(self, raw, regs=None, zf=False):
        machine, row = self.machine(raw, regs, zf)
        return machine, machine.step(row)

    def test_decode_names_sizes_widths(self):
        cases = (
            ([0xC8, 0x20, 0x00, 0x00], "enter", 4, 8),
            ([0xE2, 0xFE], "loop", 2, 4),
            ([0xE1, 0x05], "loope", 2, 4),
            ([0xE0, 0x05], "loopne", 2, 4),
            ([0xE3, 0x05], "jrcxz", 2, 4),
            ([0x91], "xchg", 1, 4),
            ([0x48, 0x91], "xchg", 2, 8),
            ([0x66, 0x91], "xchg", 2, 2),
            ([0x49, 0x97], "xchg", 2, 8),
            ([0x41, 0x90], "xchg", 2, 4),
            ([0x8F, 0x00], "popm", 2, 8),
            ([0x8F, 0xC0], "popm", 2, 8),
            # Siblings that already decoded keep decoding.
            ([0x90], "nop", 1, 4),
            ([0xF3, 0x90], "nop", 2, 4),
            ([0x87, 0xC8], "xchg", 2, 4),
            ([0xC9], "leave", 1, 4),
            ([0xFF, 0x30], "pushm", 2, 8),
        )
        for raw, op, size, width in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width), (op, size, width), raw)
        row = x86_115.decode(window([0xC8, 0x00, 0x01, 0x21]), 0)
        self.assertEqual((row.a, row.b), (("i", 0x100), ("i", 1)))
        self.assertEqual(x86_115.decode(window([0xE2, 0xFE]), 0).target, 0)
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x8F, 0xC8]), 0)  # group 1a has only /0

    def test_enter_level0_frame_and_leave_round_trip(self):
        top = x86_115.STACK_TOP - 0x100
        machine, _ = self.step([0xC8, 0x20, 0x00, 0x00],
                               {RSP: top, RBP: 0x1111})
        self.assertEqual(machine.memory.read(top - 8, 8), 0x1111)
        self.assertEqual(machine.regs[RBP], top - 8)
        self.assertEqual(machine.regs[RSP], top - 8 - 0x20)
        machine.step(x86_115.decode(window([0xC9]), 0))
        self.assertEqual(machine.regs[RBP], 0x1111)
        self.assertEqual(machine.regs[RSP], top)

    def test_enter_nesting_levels_copy_display_pointers(self):
        top = x86_115.STACK_TOP - 0x100
        # Level 1: push RBP, push the new frame pointer, allocate.
        machine, _ = self.step([0xC8, 0x10, 0x00, 0x01],
                               {RSP: top, RBP: 0x1111})
        self.assertEqual(machine.memory.read(top - 8, 8), 0x1111)
        self.assertEqual(machine.memory.read(top - 16, 8), top - 8)
        self.assertEqual(machine.regs[RBP], top - 8)
        self.assertEqual(machine.regs[RSP], top - 16 - 0x10)
        # Level 2: one display pointer is copied from [old RBP - 8]
        # between the saved RBP and the pushed frame pointer.
        machine, row = self.machine([0xC8, 0x20, 0x00, 0x02],
                                    {RSP: top, RBP: top + 0x40})
        machine.memory.write(top + 0x38, 8, 0xAAAA)
        machine.step(row)
        self.assertEqual(machine.memory.read(top - 8, 8), top + 0x40)
        self.assertEqual(machine.memory.read(top - 16, 8), 0xAAAA)
        self.assertEqual(machine.memory.read(top - 24, 8), top - 8)
        self.assertEqual(machine.regs[RBP], top - 8)
        self.assertEqual(machine.regs[RSP], top - 24 - 0x20)
        # Level 3 copies two display pointers, [RBP-8] then [RBP-16].
        machine, row = self.machine([0xC8, 0x00, 0x00, 0x03],
                                    {RSP: top, RBP: top + 0x40})
        machine.memory.write(top + 0x38, 8, 0xAAAA)
        machine.memory.write(top + 0x30, 8, 0xBBBB)
        machine.step(row)
        self.assertEqual(machine.memory.read(top - 16, 8), 0xAAAA)
        self.assertEqual(machine.memory.read(top - 24, 8), 0xBBBB)
        self.assertEqual(machine.memory.read(top - 32, 8), top - 8)
        self.assertEqual(machine.regs[RSP], top - 32)

    def test_loop_decrements_rcx_and_wraps(self):
        machine, nxt = self.step([0xE2, 0xFE], {RCX: 2})
        self.assertEqual((nxt, machine.regs[RCX]), (0, 1))
        machine, nxt = self.step([0xE2, 0xFE], {RCX: 1})
        self.assertEqual((nxt, machine.regs[RCX]), (2, 0))
        # RCX = 0 decrements to 2**64 - 1, so the branch is taken.
        machine, nxt = self.step([0xE2, 0xFE], {RCX: 0})
        self.assertEqual((nxt, machine.regs[RCX]), (0, MASK64))

    def test_loop_preserves_flags(self):
        machine, row = self.machine([0xE2, 0xFE], {RCX: 2}, zf=True)
        machine.cf = True
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.cf)

    def test_loope_and_loopne_read_zf(self):
        for raw, zf, taken in (([0xE1, 0x05], True, True),
                               ([0xE1, 0x05], False, False),
                               ([0xE0, 0x05], True, False),
                               ([0xE0, 0x05], False, True)):
            machine, nxt = self.step(raw, {RCX: 2}, zf=zf)
            self.assertEqual(nxt, 7 if taken else 2, (raw, zf))
            self.assertEqual(machine.regs[RCX], 1)
        # RCX reaching zero ends the loop whatever ZF says.
        _, nxt = self.step([0xE1, 0x05], {RCX: 1}, zf=True)
        self.assertEqual(nxt, 2)
        _, nxt = self.step([0xE0, 0x05], {RCX: 1}, zf=False)
        self.assertEqual(nxt, 2)

    def test_loope_unmodeled_zf_halts_before_decrement(self):
        machine, row = self.machine([0xE1, 0x05], {RCX: 2})
        machine.unsupported_flags.add("zf")
        with self.assertRaises(x86_115.Halt):
            machine.step(row)
        self.assertEqual(machine.regs[RCX], 2)

    def test_jrcxz_does_not_decrement(self):
        machine, nxt = self.step([0xE3, 0x05], {RCX: 0})
        self.assertEqual((nxt, machine.regs[RCX]), (7, 0))
        machine, nxt = self.step([0xE3, 0x05], {RCX: 5})
        self.assertEqual((nxt, machine.regs[RCX]), (2, 5))

    def test_xchg_accumulator_widths(self):
        machine, _ = self.step([0x91], {RAX: 0xAAAAAAAA11111111,
                                        RCX: 0xBBBBBBBB22222222})
        self.assertEqual(machine.regs[RAX], 0x22222222)
        self.assertEqual(machine.regs[RCX], 0x11111111)
        machine, _ = self.step([0x48, 0x91], {RAX: 0xAAAAAAAA11111111,
                                              RCX: 0xBBBBBBBB22222222})
        self.assertEqual(machine.regs[RAX], 0xBBBBBBBB22222222)
        self.assertEqual(machine.regs[RCX], 0xAAAAAAAA11111111)
        machine, _ = self.step([0x66, 0x91], {RAX: 0x111111111111AAAA,
                                              RCX: 0x222222222222BBBB})
        self.assertEqual(machine.regs[RAX], 0x111111111111BBBB)
        self.assertEqual(machine.regs[RCX], 0x222222222222AAAA)

    def test_xchg_rex_b_registers(self):
        machine, _ = self.step([0x49, 0x97], {RAX: 1, R15: 2})
        self.assertEqual((machine.regs[RAX], machine.regs[R15]), (2, 1))
        machine, _ = self.step([0x41, 0x90], {RAX: 0xAAAAAAAA11111111,
                                              R8: 0xBBBBBBBB22222222})
        self.assertEqual(machine.regs[RAX], 0x22222222)
        self.assertEqual(machine.regs[R8], 0x11111111)

    def test_popm_to_memory(self):
        top = x86_115.STACK_TOP - 0x100
        machine, row = self.machine([0x8F, 0x00], {RSP: top, RAX: top + 0x40})
        machine.memory.write(top, 8, 0xDEAD)
        machine.step(row)
        self.assertEqual(machine.regs[RSP], top + 8)
        self.assertEqual(machine.memory.read(top + 0x40, 8), 0xDEAD)

    def test_popm_rsp_addressing_uses_incremented_rsp(self):
        top = x86_115.STACK_TOP - 0x100
        # pop [rsp]: the address is computed after RSP += 8, so the popped
        # value lands in the slot above the one it came from.
        machine, row = self.machine([0x8F, 0x04, 0x24], {RSP: top})
        machine.memory.write(top, 8, 0xAA)
        machine.memory.write(top + 8, 8, 0xBB)
        machine.step(row)
        self.assertEqual(machine.regs[RSP], top + 8)
        self.assertEqual(machine.memory.read(top + 8, 8), 0xAA)
        self.assertEqual(machine.memory.read(top, 8), 0xAA)
        # pop [rsp - 8] therefore writes back into the popped slot itself.
        machine, row = self.machine([0x8F, 0x44, 0x24, 0xF8], {RSP: top})
        machine.memory.write(top - 8, 8, 0xCC)
        machine.memory.write(top, 8, 0xAA)
        machine.step(row)
        self.assertEqual(machine.regs[RSP], top + 8)
        self.assertEqual(machine.memory.read(top, 8), 0xAA)
        self.assertEqual(machine.memory.read(top - 8, 8), 0xCC)

    def test_popm_register_and_pop_rsp(self):
        top = x86_115.STACK_TOP - 0x100
        machine, row = self.machine([0x8F, 0xC0], {RSP: top})
        machine.memory.write(top, 8, 0xDEAD)
        machine.step(row)
        self.assertEqual((machine.regs[RAX], machine.regs[RSP]), (0xDEAD, top + 8))
        machine, row = self.machine([0x8F, 0xC4], {RSP: top})
        machine.memory.write(top, 8, top + 0x80)
        machine.step(row)
        self.assertEqual(machine.regs[RSP], top + 0x80)


if __name__ == "__main__":
    unittest.main()
