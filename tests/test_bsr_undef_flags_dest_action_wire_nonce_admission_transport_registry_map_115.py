#!/usr/bin/env python3
"""BSR undefined flags/destination in action-wire-nonce-admission / transport-registry-map (#115).

BSR occurs in the named bodies of both tools
(action_wire_nonce_admission_115 REHASH 0x3ee0ed0: 49 0f bd cd
bsr rcx, r13 at 0x3ee0faf; transport_registry_map_115 RESERVE
0x47642d0: 48 0f bd c9 bsr rcx, rcx at 0x47643b2, RESERVE_END
0x47649a0: 48 0f bd c9 at 0x4764a82). BSR defines only ZF (set iff
the source is zero); CF, OF, SF, AF and PF are undefined and the
destination is undefined when the source is zero (Intel SDM). Both
interpreters left CF/OF/SF/PF holding the previous instruction's
values and left the destination unchanged on a zero source, so a
later jb/js/jl/setcc/cmov/adc (or pushf in transport-registry-map)
silently consumed stale state as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_nonce_admission_115 as action  # noqa: E402
import transport_registry_map_115 as transport  # noqa: E402

MODULES = (action, transport)
BSR_RCX_RCX = bytes.fromhex("480fbdc9")  # pinned transport bytes
UNDEF = ("cf", "of", "sf", "af", "pf")


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def run_bsr(mod, source):
    machine = mod.Machine(None)
    machine.regs[mod.RCX] = source
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    for flag in UNDEF + ("zf",):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: BSR_RCX_RCX.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class BsrUndefFlagsDest(unittest.TestCase):
    def test_nonzero_index_zf_and_undef_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_bsr(mod, 0x8000)
            self.assertEqual(m.regs[mod.RCX], 15, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_zero_source_zf_set_dest_and_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_bsr(mod, 0)
            self.assertTrue(m.zf, mod.__name__)
            self.assertEqual(m.regs[mod.RCX], mod.POISON, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_undef_flag_conditions_halt_zf_condition_works_both(self):
        for mod in MODULES:
            m = run_bsr(mod, 0x8000)
            self.assertFalse(m.condition(4), mod.__name__)  # je: ZF defined
            self.assertTrue(m.condition(5), mod.__name__)   # jne
            for code in (0, 2, 6, 8, 10, 12, 14):  # jo/jb/jbe/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_setb_and_adc_on_undef_cf_halt_both(self):
        for mod in MODULES:
            m = run_bsr(mod, 0x8000)
            for code in ("0f92c0", "4811c8"):  # setb al; adc rax, rcx
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    step(mod, m, code)

    def test_pushf_on_undef_flags_halts_transport(self):
        m = run_bsr(transport, 0x8000)
        with self.assertRaises(transport.Halt):
            step(transport, m, "9c")  # pushf reads CF/PF/ZF/SF/OF

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run_bsr(mod, 0x8000)
            step(mod, m, "4839c0")  # cmp rax, rax
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je


if __name__ == "__main__":
    unittest.main()
