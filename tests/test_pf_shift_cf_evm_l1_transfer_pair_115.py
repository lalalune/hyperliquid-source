"""PF + shift CF/OF in evm_l1_to_evm_transfer / evm_l1_transfer_json (#115).

Neither emulator modelled PF: flags_logic/add/adc/sbb/sub never set it and
cond() rejected JP/JNP (codes 10/11). evm_l1_to_evm_transfer additionally
routed shl/shr/sar through flags_logic, clearing CF, leaving OF unknown,
and clobbering flags on a masked count of 0. x86: PF is even parity of
the result low byte; shift CF is the last bit shifted out, OF is defined
for count 1, and count 0 changes no flag.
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


MODULES = [load("evm_l1_to_evm_transfer_115"),
           load("evm_l1_transfer_json_115")]
VA = 0x1000


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.image = types.SimpleNamespace(code=lambda va, n: b"\x90" * n, reloc={},
                                    relative={}, section_of=lambda at: (None,))
    m.override, m.cache = {}, {}
    m.reset()
    return m


def shift(mod, kind, value, count, size=32):
    m = machine(mod)
    m.regs[0] = value
    m.zf = m.sf = m.cf = m.pf = True
    m.of = True
    m.cache[VA] = {"op": 0xC1, "size": size, "len": 3, "rm": ("r", 0),
                   "reg": kind, "imm": count, "rex": 0, "rep": 0, "fs": 0}
    m.step(VA)
    return m


class PfShiftCf(unittest.TestCase):
    def test_pf_from_result_low_byte_and_jp_jnp(self):
        cases = [("flags_logic", (3, 32), True), ("flags_logic", (2, 32), False),
                 ("flags_add", (1, 2, 32), True), ("flags_add", (0xFF, 1, 32), True),
                 ("flags_sub", (3, 1, 32), False), ("flags_adc", (1, 1, 32), False),
                 ("flags_sbb", (3, 0, 32), True)]
        for mod in MODULES:
            for name, args, expected in cases:
                with self.subTest(tool=mod.__name__, fn=name, args=args):
                    m = machine(mod)
                    m.cf = False
                    m.pf = None
                    getattr(m, name)(*args)
                    self.assertEqual(m.pf, expected)
                    self.assertEqual(m.cond(10, VA), expected)       # jp
                    self.assertEqual(m.cond(11, VA), not expected)   # jnp

    def test_shift_cf_of_pf(self):
        # (kind, value, count, res, cf, of, pf)
        cases = [(4, 0x80000000, 1, 0, True, True, True),
                 (4, 0x40000000, 1, 0x80000000, False, True, True),
                 (5, 0x80000001, 1, 0x40000000, True, True, True),
                 (5, 0x00000003, 1, 0x00000001, True, False, False),
                 (7, 0x80000001, 1, 0xC0000000, True, False, True),
                 (4, 0xC0000000, 2, 0, True, None, True)]
        for mod in MODULES:
            for kind, value, count, res, cf, of, pf in cases:
                with self.subTest(tool=mod.__name__, kind=kind, value=value):
                    m = shift(mod, kind, value, count)
                    self.assertEqual(m.regs[0] & 0xFFFFFFFF, res)
                    self.assertEqual((m.cf, m.of, m.pf), (cf, of, pf))

    def test_shift_count_zero_preserves_flags(self):
        for mod in MODULES:
            for kind in (4, 5, 7):
                m = shift(mod, kind, 0x12345678, 32)  # imm 32 masks to 0
                self.assertEqual(m.regs[0], 0x12345678, mod.__name__)
                self.assertTrue(m.zf and m.sf and m.cf and m.pf and m.of,
                                mod.__name__)


if __name__ == "__main__":
    unittest.main()
