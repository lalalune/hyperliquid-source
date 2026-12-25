"""Group-2 shift completeness for quantities_price_map / ripemd160 (#115).

Both evaluators rejected rcl/rcr/sal (reg fields 2/3/6) and the D2
byte-shift-by-CL form, and a masked shift/rotate count of 0 wrote the
width-truncated result back, clearing the upper half of a 32-bit
register.  Hardware: SAL is the SHL alias, RCL/RCR rotate through CF
on a bits+1 ring, and count 0 changes neither the operand nor flags.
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


MODULES = [load("quantities_price_map_115"), load("ripemd160_precompile_115")]


def run(mod, code, rax=0, rcx=0, cf=False):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RCX] = rcx
    machine.cf = cf
    machine.zf = machine.sf = machine.pf = True
    row = mod.decode(lambda va, n: (bytes(code) + b"\x90" * 16)[:n], 0x1000)
    machine.step(row)
    return machine, row


class Group2ShiftTest(unittest.TestCase):
    def test_rcl_rcr_through_carry(self):
        for mod in MODULES:
            # rcl eax, 1 with CF=1: 0x80000000 -> 0x00000001, CF=1
            m, row = run(mod, [0xD1, 0xD0], rax=0x80000000, cf=True)
            self.assertEqual((row.op, m.regs[mod.RAX], m.cf), ("rcl", 1, True))
            self.assertTrue(m.zf and m.sf and m.pf)  # rotates keep SF/ZF/PF
            # rcr eax, cl (cl=1) with CF=1: 0 -> 0x80000000, CF=0
            m, row = run(mod, [0xD3, 0xD8], rax=0, rcx=1, cf=True)
            self.assertEqual((row.op, m.regs[mod.RAX], m.cf), ("rcr", 0x80000000, False))
            # rcl eax, 33: the count is masked to 5 bits, so this rotates by 1
            m, _ = run(mod, [0xC1, 0xD0, 33], rax=0x12345678, cf=True)
            self.assertEqual((m.regs[mod.RAX], m.cf), (0x2468ACF1, False))

    def test_sal_alias_and_d2_byte_by_cl(self):
        for mod in MODULES:
            # sal eax, 3 == shl eax, 3
            m, row = run(mod, [0xC1, 0xF0, 3], rax=0x10000001)
            self.assertEqual((row.op, m.regs[mod.RAX], m.cf), ("sal", 0x80000008, False))
            # D2: rcl al, cl (cl=1), CF=0: 0x81 -> 0x02, CF=1, upper kept
            m, row = run(mod, [0xD2, 0xD0], rax=0xFF00FF81, rcx=1)
            self.assertEqual((row.op, row.width, m.regs[mod.RAX], m.cf),
                             ("rcl", 1, 0xFF00FF02, True))
            # D2: sal al, cl (cl=2): 0x41 -> 0x04, CF=1
            m, row = run(mod, [0xD2, 0xF0], rax=0x41, rcx=2)
            self.assertEqual((row.op, m.regs[mod.RAX] & 0xFF, m.cf), ("sal", 0x04, True))

    def test_masked_count_zero_keeps_flags_clears_upper_half(self):
        for mod in MODULES:
            for code in ([0xC1, 0xE0, 0], [0xC1, 0xC0, 0], [0xC1, 0xD0, 0], [0xC1, 0xF0, 32]):
                m, _ = run(mod, code, rax=0xDEADBEEF12345678, cf=True)
                self.assertEqual(m.regs[mod.RAX], 0x12345678, code)
                self.assertTrue(m.cf and m.zf and m.sf and m.pf, code)


if __name__ == "__main__":
    unittest.main()
