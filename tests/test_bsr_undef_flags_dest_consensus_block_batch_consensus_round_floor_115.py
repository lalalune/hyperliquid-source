#!/usr/bin/env python3
"""BSR undefined flags/destination in consensus block-batch / round-floor (#115).

Pinned signer-check body 0x57e8bd0 (called by both tools) uses
0f bd cd bsr ecx, ebp at 0x57e920d. BSR defines only ZF (set iff the
source is zero); CF, OF, SF, AF and PF are undefined and the
destination is undefined when the source is zero (Intel SDM). Both
interpreters left CF/OF/SF/PF holding the previous instruction's
values and left the destination unchanged on a zero source, so a
later jb/js/jl/setcc/cmov/adc or a read of the destination silently
consumed stale state as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_block_batch_115 as batch  # noqa: E402
import consensus_round_floor_115 as floor  # noqa: E402

MODULES = (batch, floor)
BSR_ECX_ECX = bytes.fromhex("0fbdcd")   # bsr ecx, ebp (pinned bytes)
UNDEF = ("cf", "of", "sf", "af", "pf")


def run_bsr(mod, source):
    machine = mod.Machine(None)
    machine.regs[mod.RBP] = source
    for flag in UNDEF + ("zf",):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: BSR_ECX_ECX.ljust(16, b"\x90")[:n], 0x1000)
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
                row = mod.decode(
                    lambda va, n, c=code: bytes.fromhex(c).ljust(16, b"\x90")[:n],
                    0x1000)
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.step(row)


if __name__ == "__main__":
    unittest.main()
