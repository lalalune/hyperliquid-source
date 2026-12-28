"""CMPXCHG8B/CMPXCHG16B in the shared x86 interpreter (#115).

``tools/x86_115.py`` decoded the byte/word/dword/qword CMPXCHG forms
(0F B0/B1) but not the double-width group-9 form CMPXCHG8B (0F C7 /1,
CMPXCHG16B with REX.W), so the atomic compare-exchange compilers emit
for 64/128-bit atomics was undecodable. CMPXCHG8B compares EDX:EAX
with m64: on equality ECX:EBX is stored and ZF set, otherwise m64
loads into EDX:EAX and ZF clears; CMPXCHG16B does the same at 128
bits with RDX:RAX and RCX:RBX. Only ZF is defined afterwards.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(raw, setup):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = x86_115.HEAP_BASE
    setup(machine)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


class Cmpxchg8bTests(unittest.TestCase):
    def test_cmpxchg8b_equal_stores_ecx_ebx(self):
        # f0 0f c7 0b: lock cmpxchg8b [rbx]
        def setup(m):
            m.memory.write(x86_115.HEAP_BASE, 8, 0x2222222211111111)
            m.regs[x86_115.RAX] = 0x11111111
            m.regs[x86_115.RDX] = 0x22222222
            m.regs[x86_115.RBX] = x86_115.HEAP_BASE
            m.regs[x86_115.RCX] = 0x44444444
            # EBX is the low half of the address register here, so the
            # stored low dword is HEAP_BASE's low dword.
        machine = step([0xF0, 0x0F, 0xC7, 0x0B], setup)
        self.assertTrue(machine.zf)
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 8),
                         0x44444444 << 32 | (x86_115.HEAP_BASE & 0xFFFFFFFF))

    def test_cmpxchg8b_unequal_loads_edx_eax(self):
        def setup(m):
            m.memory.write(x86_115.HEAP_BASE, 8, 0x2222222211111111)
            m.regs[x86_115.RAX] = 0x9999999999999999
            m.regs[x86_115.RDX] = 0x8888888888888888
        machine = step([0x0F, 0xC7, 0x0B], setup)
        self.assertFalse(machine.zf)
        self.assertEqual(machine.regs[x86_115.RAX], 0x11111111)
        self.assertEqual(machine.regs[x86_115.RDX], 0x22222222)
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 8),
                         0x2222222211111111)

    def test_cmpxchg16b_unequal_loads_rdx_rax(self):
        # 48 0f c7 0b: cmpxchg16b [rbx]
        value = 0x22222222222222221111111111111111
        def setup(m):
            m.memory.write(x86_115.HEAP_BASE, 16, value)
            m.regs[x86_115.RAX] = 0
            m.regs[x86_115.RDX] = 0
        machine = step([0x48, 0x0F, 0xC7, 0x0B], setup)
        self.assertFalse(machine.zf)
        self.assertEqual(machine.regs[x86_115.RAX], 0x1111111111111111)
        self.assertEqual(machine.regs[x86_115.RDX], 0x2222222222222222)

    def test_cmpxchg8b_register_operand_rejected(self):
        # 0f c7 c8: group 9 /1 with mod=3 is #UD, not a register form.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xC7, 0xC8]), 0)


if __name__ == "__main__":
    unittest.main()
