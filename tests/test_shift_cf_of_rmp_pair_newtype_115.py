"""Shift CF/OF in the rmp_pair_vec / rmp_newtype_forward emulators (#115).

shl/shr/sar (C1 imm8 and D3 by-CL) routed through flags_logic, which
clears CF and leaves OF unknown, and a masked C1 count of 0 overwrote
ZF/SF/CF/PF/OF. x86: CF is the last bit shifted out, OF is defined for
count 1, count 0 changes no flag. rol likewise never set CF/OF (and
crashed for byte/word counts above the operand width).
"""
import importlib.util
import pathlib
import sys
import types
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent / "tools"
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load("rmp_pair_vec_115"), load("rmp_newtype_forward_115")]
VA = 0x1000


def shift(mod, kind, value, count, size=32, by_cl=False):
    """Run one C1 /kind imm8 (or D3 /kind by CL) shift on eax via Machine.step."""
    m = mod.Machine.__new__(mod.Machine)
    m.image = types.SimpleNamespace(code=lambda va, n: b"\x90" * n, reloc={},
                                    relative={}, section_of=lambda at: (None,))
    m.override, m.cache = {}, {}
    m.reset()
    m.regs[0] = value
    m.regs[1] = count
    m.zf = m.sf = m.cf = m.pf = True  # sentinels: every flag must be decided
    m.of = True
    m.cache[VA] = {"op": 0xD3 if by_cl else 0xC1, "size": size, "len": 3,
                   "rm": ("r", 0), "reg": kind, "imm": count, "rex": 0,
                   "rep": 0, "fs": 0}
    m.step(VA)
    return m


class ShiftCfOf(unittest.TestCase):
    def check(self, kind, value, count, res, cf, of, size=32, by_cl=False):
        for mod in MODULES:
            m = shift(mod, kind, value, count, size, by_cl)
            self.assertEqual(m.regs[0] & ((1 << size) - 1), res, mod.__name__)
            self.assertEqual(m.cf, cf, mod.__name__)
            self.assertEqual(m.of, of, mod.__name__)

    def test_shl_cf_of(self):
        self.check(4, 0x80000000, 1, 0, True, True)
        self.check(4, 0x40000000, 1, 0x80000000, False, True)
        self.check(4, 0xC0000000, 2, 0, True, None)
        self.check(4, 0x0000FFFF, 17, 0, False, None, size=16)
        self.check(4, 0xFF, 9, 0, False, None, size=8)
        self.check(4, 0x80000000, 1, 0, True, True, by_cl=True)

    def test_shr_cf_of(self):
        self.check(5, 0x80000001, 1, 0x40000000, True, True)
        self.check(5, 0x00000003, 1, 0x00000001, True, False)
        self.check(5, 0x00000002, 2, 0, True, None)
        self.check(5, 0x0000FFFF, 17, 0, False, None, size=16)
        self.check(5, 0x80000001, 1, 0x40000000, True, True, by_cl=True)

    def test_sar_cf_of(self):
        self.check(7, 0x80000001, 1, 0xC0000000, True, False)
        self.check(7, 0xFFFFFFFE, 2, 0xFFFFFFFF, True, None)
        self.check(7, 0x80000000, 31, 0xFFFFFFFF, False, None)
        self.check(7, 0x00008000, 17, 0xFFFF, True, None, size=16)
        self.check(7, 0x80000001, 1, 0xC0000000, True, False, by_cl=True)

    def test_rol_cf_of(self):
        self.check(0, 0x80000000, 1, 1, True, True)
        self.check(0, 0x40000000, 1, 0x80000000, False, True)
        self.check(0, 0x12345678, 8, 0x34567812, False, None)
        self.check(0, 0x81, 9, 0x03, True, None, size=8)
        self.check(0, 0x8001, 17, 0x0003, True, None, size=16)

    def test_count_zero_preserves_flags(self):
        for kind in (0, 4, 5, 7):
            for mod in MODULES:
                m = shift(mod, kind, 0x12345678, 32)  # imm 32 masks to 0
                self.assertEqual(m.regs[0], 0x12345678, mod.__name__)
                self.assertTrue(m.zf and m.sf and m.cf and m.pf and m.of,
                                mod.__name__)
        for kind in (4, 5, 7):
            for mod in MODULES:
                m = shift(mod, kind, 0x12345678, 32, by_cl=True)
                self.assertEqual(m.regs[0], 0x12345678, mod.__name__)
                self.assertTrue(m.zf and m.sf and m.cf and m.pf and m.of,
                                mod.__name__)


if __name__ == "__main__":
    unittest.main()
