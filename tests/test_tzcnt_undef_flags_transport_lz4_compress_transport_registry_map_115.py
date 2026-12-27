#!/usr/bin/env python3
"""TZCNT undefined flags in the transport-lz4 / transport-registry interpreters (#115).

A TZCNT occurs in the named bodies of both tools
(transport_lz4_compress_115 match-counter body 0x477e7c0:
f3 48 0f bc c5 tzcnt rax,rbp at 0x477e8ba;
transport_registry_map_115 entry body 0x476f260:
f3 0f bc cf tzcnt ecx,edi at 0x476f31c).
TZCNT defines only CF (set iff the source is zero) and ZF (set iff
the count is zero); OF, SF, AF and PF are undefined (Intel SDM).
Both interpreters set CF/ZF and left OF/SF/PF holding whatever the
previous instruction produced, so a later jo/js/jp/jl/setcc/cmov
silently consumed a stale flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_lz4_compress_115 as lz4  # noqa: E402
import transport_registry_map_115 as registry  # noqa: E402

MODULES = (lz4, registry)
TZCNT_RAX_RAX = bytes.fromhex("f3480fbcc0")


def run_tzcnt(mod, source):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = source
    # Stale defined-looking values from a previous instruction.
    machine.of = machine.sf = machine.pf = True
    machine.cf = machine.zf = True
    row = mod.decode(lambda va, n: TZCNT_RAX_RAX.ljust(16, b"\x90")[:n],
                     0x1000)
    machine.step(row)
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_undefined_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            self.assertEqual(m.regs[mod.RAX], 4, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_condition_on_undefined_flag_halts_both(self):
        # jo, js, jp, jl, jle all read OF/SF/PF.
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            for code in (0, 8, 10, 12, 14):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_setcc_on_undefined_flag_halts_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            row = mod.decode(
                lambda va, n: bytes.fromhex("0f90c0").ljust(16, b"\x90")[:n],
                0x1000)  # seto al
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)

    def test_defined_cf_zf_conditions_still_work_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0)  # count 64, CF=1, ZF=0
            self.assertEqual(m.regs[mod.RAX], 64, mod.__name__)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertTrue(m.condition(2), mod.__name__)   # jb
            self.assertFalse(m.condition(4), mod.__name__)  # je
            m = run_tzcnt(mod, 1)  # count 0, CF=0, ZF=1
            self.assertEqual(m.regs[mod.RAX], 0, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)   # je
            self.assertFalse(m.condition(2), mod.__name__)  # jb


if __name__ == "__main__":
    unittest.main()
