#!/usr/bin/env python3
"""Shift/rotate OF undefined for count > 1 in twap-slice / vault-withdraw-gate (#115).

Multi-bit shifts occur in the named bodies of both tools
(twap_slice_115 perp slice 0x5a305e0: 48 c1 ee 35 shr rsi,0x35 at
0x5a308b6, 48 c1 fa 3f sar rdx,0x3f at 0x5a30924;
vault_withdraw_gate_115 body 0x44ab4a0: 49 c1 f9 3f sar r9,0x3f at
0x44ab731, and body 0x45578e0: 49 c1 e4 03 shl r12,3 at 0x4557978,
c1 e8 1f shr eax,0x1f at 0x4557a01).
For SHL/SHR/SAR and ROL/ROR/RCL/RCR, OF is defined only when the
(masked) count is 1; for a count greater than 1 OF is undefined, and
AF is undefined after SHL/SHR/SAR at any nonzero count (Intel SDM).
Both interpreters instead forced OF to False after a multi-bit shift
(via set_logic) and left OF stale after a multi-bit rotate, so a
later jo/jl/setcc/cmov silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import twap_slice_115 as twap  # noqa: E402
import vault_withdraw_gate_115 as vault  # noqa: E402

MODULES = (twap, vault)


def run(mod, hexbytes, value, of=True):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = value
    machine.of = of
    machine.af = True
    machine.cf = True
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ShiftRotateOfUndef(unittest.TestCase):
    def test_shift_count_gt1_poisons_of_and_af_both(self):
        for mod in MODULES:
            for code in ("48c1e035", "48c1e835", "48c1f83f"):  # shl/shr/sar rax,>1
                m = run(mod, code, 0x8000000000000000)
                self.assertIsNone(m.of, (mod.__name__, code))
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_rotate_count_gt1_poisons_of_both(self):
        for mod in MODULES:
            for code in ("48c1c002", "48c1c802", "48c1d002", "48c1d802"):
                m = run(mod, code, 0x8000000000000001)  # rol/ror/rcl/rcr rax,2
                self.assertIsNone(m.of, (mod.__name__, code))

    def test_condition_on_undefined_of_halts_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e835", 0x10)  # shr rax,0x35 -> 0
            self.assertTrue(m.zf, mod.__name__)
            for code in (0, 1, 12, 13, 14, 15):  # jo/jno/jl/jge/jle/jg
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            row = mod.decode(
                lambda va, n: bytes.fromhex("0f90c0").ljust(16, b"\x90")[:n],
                0x1000)  # seto al
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)

    def test_defined_flags_still_work_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e835", 0x10)  # shr rax,0x35
            self.assertTrue(m.condition(4), mod.__name__)    # je (ZF defined)
            self.assertFalse(m.condition(2), mod.__name__)   # jb (CF defined)
            m = run(mod, "48d1e8", 0x8000000000000000)  # shr rax,1: OF=old MSB
            self.assertIs(m.of, True, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)
            self.assertTrue(m.condition(0), mod.__name__)    # jo
            m = run(mod, "48c1c001", 0x8000000000000000)  # rol rax,1
            self.assertIs(m.of, True, mod.__name__)  # SF(0) != CF(1)
            m = run(mod, "48c1e800", 0x10)  # shr rax,0: flags unchanged
            self.assertIs(m.of, True, mod.__name__)
            self.assertIs(m.af, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
