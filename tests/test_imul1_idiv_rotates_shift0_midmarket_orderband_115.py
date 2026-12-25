"""Group-3 imul/idiv, group-2 rotates and shift count 0 (#115).

Both evaluators rejected F6/F7 /5 (imul r/m) and /7 (idiv r/m), and a
masked shift/rotate count of 0 wrote the width-truncated result back,
clearing the upper half of a 32-bit register.  order_band_gates also
rejected rol/ror/rcl/rcr (reg fields 0-3) and the D2 byte-shift-by-CL
form, and its shld/shrd count 0 wrote back too.  Hardware: one-operand
imul writes the full signed product to DX:AX (AX for byte), idiv
truncates toward zero with the remainder taking the dividend's sign,
rotates through CF run on a bits+1 ring, and count 0 changes neither
the operand nor flags.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda *a, **k: []
    _stub.eh_frame_records = lambda *a, **k: []
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("mid_market_order_builder_115"), load("order_band_gates_115")]


def run(mod, code, rax=0, rbx=0, rcx=0, rdx=0, cf=False):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RBX] = rbx
    machine.regs[mod.RCX] = rcx
    machine.regs[mod.RDX] = rdx
    machine.cf = cf
    machine.zf = machine.sf = machine.pf = True
    row = mod.decode(lambda va, n: (bytes(code) + b"\x90" * 16)[:n], 0x1000)
    machine.step(row)
    return machine, row


class Group3AndShiftTest(unittest.TestCase):
    def test_imul1_signed_product(self):
        for mod in MODULES:
            # imul ebx: eax=-6, ebx=7 -> edx:eax = -42, CF=OF=0 (fits)
            m, row = run(mod, [0xF7, 0xEB], rax=0xFFFFFFFA, rbx=7, rdx=0x1234)
            self.assertEqual(row.op, "imul1")
            self.assertEqual((m.regs[mod.RAX], m.regs[mod.RDX]), (0xFFFFFFD6, 0xFFFFFFFF))
            self.assertFalse(m.cf or m.of)
            # imul bl: al=100, bl=3 -> ax=300, CF=OF=1, upper rax kept
            m, _ = run(mod, [0xF6, 0xEB], rax=0x1234000000000064, rbx=3)
            self.assertEqual(m.regs[mod.RAX], 0x123400000000012C)
            self.assertTrue(m.cf and m.of)

    def test_idiv_truncates_toward_zero(self):
        for mod in MODULES:
            # idiv ebx: edx:eax=-100, ebx=7 -> eax=-14, edx=-2
            m, row = run(mod, [0xF7, 0xFB], rax=0xFFFFFF9C, rbx=7, rdx=0xFFFFFFFF)
            self.assertEqual(row.op, "idiv")
            self.assertEqual((m.regs[mod.RAX], m.regs[mod.RDX]), (0xFFFFFFF2, 0xFFFFFFFE))
            # idiv bl: ax=-100, bl=7 -> al=-14, ah=-2, upper rax kept
            m, _ = run(mod, [0xF6, 0xFB], rax=0x123400000000FF9C, rbx=7)
            self.assertEqual(m.regs[mod.RAX], 0x123400000000FEF2)
            # quotient 2**31 does not fit eax; division by zero faults
            with self.assertRaises(mod.Halt):
                run(mod, [0xF7, 0xFB], rax=0x80000000, rbx=1, rdx=0)
            with self.assertRaises(mod.Halt):
                run(mod, [0xF7, 0xFB], rax=1, rbx=0, rdx=0)

    def test_rotates_and_d2_byte_by_cl(self):
        for mod in MODULES:
            # rol eax, 1: 0x80000001 -> 0x00000003, CF=1, SF/ZF/PF kept
            m, row = run(mod, [0xD1, 0xC0], rax=0x80000001)
            self.assertEqual((row.op, m.regs[mod.RAX], m.cf), ("rol", 3, True))
            self.assertTrue(m.zf and m.sf and m.pf)
            # rcr eax, cl (cl=1) with CF=1: 0 -> 0x80000000, CF=0
            m, row = run(mod, [0xD3, 0xD8], rax=0, rcx=1, cf=True)
            self.assertEqual((row.op, m.regs[mod.RAX], m.cf), ("rcr", 0x80000000, False))
            # rol al, cl (cl=1): al=0x81 -> 0x03 at byte width, upper kept
            m, row = run(mod, [0xD2, 0xC0], rax=0x1234000000000081, rcx=1)
            self.assertEqual((row.op, row.width, m.regs[mod.RAX]),
                             ("rol", 1, 0x1234000000000003))

    def test_shift_count_zero_writes_nothing(self):
        for mod in MODULES:
            # shl eax, cl with cl=32 masks to 0: rax and flags unchanged
            m, _ = run(mod, [0xD3, 0xE0], rax=0x123456789ABCDEF0, rcx=32, cf=True)
            self.assertEqual(m.regs[mod.RAX], 0x123456789ABCDEF0)
            self.assertTrue(m.cf and m.zf and m.sf and m.pf)
            # rol eax, cl with cl=0: same
            m, _ = run(mod, [0xD3, 0xC0], rax=0x123456789ABCDEF0, rcx=0, cf=True)
            self.assertEqual(m.regs[mod.RAX], 0x123456789ABCDEF0)
            self.assertTrue(m.cf)
        # shld eax, ebx, 0 in order_band_gates: rax and flags unchanged
        mod = MODULES[1]
        m, row = run(mod, [0x0F, 0xA4, 0xD8, 0x00],
                     rax=0x123456789ABCDEF0, rbx=0xFFFFFFFF, cf=True)
        self.assertEqual(row.op, "shld")
        self.assertEqual(m.regs[mod.RAX], 0x123456789ABCDEF0)
        self.assertTrue(m.cf and m.zf and m.sf and m.pf)


if __name__ == "__main__":
    unittest.main()
