#!/usr/bin/env python3
"""POP r/m (8F /0) in the TWAP advance and slice evaluators.

8F /0 is POP r/m64, or POP r/m16 under a 66 prefix (REX.W wins over
66); there is no 32-bit stack form and the other /n encodings are
undefined. Neither decoder handled 8F at all, so every form raised
EvidenceError as undecodable. The slice machine also stored the
decremented rsp for 66 54 (push sp) instead of the old sp.

The popped value is read and rsp moves before the destination is
written: pop [rsp] addresses the slot above the popped one, and
pop rsp ends at the popped value.
"""
import sys
import types
import unittest
from pathlib import Path

elf = types.ModuleType('elf_index')
elf.sections = lambda data: []
sys.modules['elf_index'] = elf
fde = types.ModuleType('fde_extents')
fde.eh_frame_records = lambda data: ([], [])
sys.modules['fde_extents'] = fde

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import twap_advance_115 as advance  # noqa: E402
import twap_slice_115 as slice_  # noqa: E402

MODULES = (advance, slice_)
VA = 0x1000
TOP = advance.STACK_TOP - 0x100


def decode(mod, code):
    data = bytes(code) + b'\x90' * 16
    return mod.decode(lambda va, n: data[va - VA:va - VA + n], VA)


def machine(mod, code, stack_value=0x1122334455667788, regs=None):
    mach = mod.Machine(None)
    mach.regs[mod.RSP] = TOP
    mach.memory.write(TOP, 8, stack_value)
    mach.memory.write(TOP + 8, 8, 0xAABBCCDDEEFF0011)
    for reg, value in (regs or {}).items():
        mach.regs[reg] = value
    mach.step(decode(mod, code))
    return mach


class PopRmDecodeTest(unittest.TestCase):
    def test_pop_rm64_register(self):
        for mod in MODULES:
            row = decode(mod, [0x8F, 0xC0])          # pop rax
            self.assertEqual((row.op, row.a, row.width, row.size),
                             ('poprm', ('r', 0), 8, 2))

    def test_pop_rm16_and_rex_w_wins(self):
        for mod in MODULES:
            row = decode(mod, [0x66, 0x8F, 0xC0])    # pop ax
            self.assertEqual((row.op, row.width, row.size), ('poprm', 2, 3))
            row = decode(mod, [0x66, 0x48, 0x8F, 0xC0])  # REX.W wins
            self.assertEqual((row.op, row.width, row.size), ('poprm', 8, 4))

    def test_pop_rm_memory_and_rex_b(self):
        for mod in MODULES:
            row = decode(mod, [0x8F, 0x00])          # pop [rax]
            self.assertEqual(row.a[0], 'm')
            self.assertEqual(row.a[1], 0)
            row = decode(mod, [0x41, 0x8F, 0xC0])    # pop r8
            self.assertEqual(row.a, ('r', 8))

    def test_undefined_group_encodings_refused(self):
        for mod in MODULES:
            for reg_field in range(1, 8):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, [0x8F, 0xC0 | (reg_field << 3)])


class PopRmStepTest(unittest.TestCase):
    def test_pop_rm64_register(self):
        for mod in MODULES:
            mach = machine(mod, [0x8F, 0xC0])
            self.assertEqual(mach.regs[mod.RAX], 0x1122334455667788)
            self.assertEqual(mach.regs[mod.RSP], TOP + 8)

    def test_pop_rm16_merges_and_moves_rsp_by_two(self):
        for mod in MODULES:
            mach = machine(mod, [0x66, 0x8F, 0xC0],
                           regs={mod.RAX: 0xFFFFFFFFFFFF0000})
            self.assertEqual(mach.regs[mod.RAX], 0xFFFFFFFFFFFF7788)
            self.assertEqual(mach.regs[mod.RSP], TOP + 2)

    def test_pop_rm64_memory(self):
        for mod in MODULES:
            mach = machine(mod, [0x8F, 0x00], regs={mod.RAX: TOP + 0x40})
            self.assertEqual(mach.memory.read(TOP + 0x40, 8),
                             0x1122334455667788)
            self.assertEqual(mach.regs[mod.RSP], TOP + 8)

    def test_pop_rsp_ends_at_popped_value(self):
        for mod in MODULES:
            mach = machine(mod, [0x8F, 0xC4])        # pop rsp
            self.assertEqual(mach.regs[mod.RSP], 0x1122334455667788)

    def test_pop_sp_merges_into_incremented_rsp(self):
        for mod in MODULES:
            mach = machine(mod, [0x66, 0x8F, 0xC4])  # pop sp
            self.assertEqual(mach.regs[mod.RSP],
                             (TOP + 2 & ~0xFFFF) | 0x7788)

    def test_pop_stack_slot_addresses_after_increment(self):
        for mod in MODULES:
            # pop [rsp]: the destination is the slot above the popped
            # one, so the popped value lands at TOP + 8 and rsp ends
            # there too.
            mach = machine(mod, [0x8F, 0x04, 0x24])
            self.assertEqual(mach.regs[mod.RSP], TOP + 8)
            self.assertEqual(mach.memory.read(TOP + 8, 8),
                             0x1122334455667788)
            self.assertEqual(mach.memory.read(TOP, 8),
                             0x1122334455667788)


class PushSpTest(unittest.TestCase):
    def test_push_sp_stores_old_sp(self):
        for mod in MODULES:
            mach = mod.Machine(None)
            mach.regs[mod.RSP] = TOP
            mach.step(decode(mod, [0x66, 0x54]))     # push sp
            self.assertEqual(mach.regs[mod.RSP], TOP - 2)
            self.assertEqual(mach.memory.read(TOP - 2, 2), TOP & 0xFFFF)


if __name__ == '__main__':
    unittest.main()
