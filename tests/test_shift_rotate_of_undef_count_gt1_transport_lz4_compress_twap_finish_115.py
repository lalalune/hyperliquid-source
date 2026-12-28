#!/usr/bin/env python3
"""Shift/rotate OF undefined for count > 1 in transport-lz4-compress / twap-finish (#115).

Multi-bit shifts occur in the named bodies of both tools
(transport_lz4_compress_115 body 0x477e950: 48 c1 e8 02 shr rax,2 at
0x477e9aa, c1 e8 14 shr eax,0x14 at 0x477ea13, body 0x477f750:
c0 e0 04 shl al,4 at 0x477f775, 48 c1 ea 07 shr rdx,7 at 0x477f7c5;
twap_finish_115 body 0x5a17dd0: 48 c1 ea 0b shr rdx,0xb at 0x5a17f47,
body 0x5a18190: 48 c1 ea 0b shr rdx,0xb at 0x5a18307).
For SHL/SHR/SAR and ROL/ROR/RCL/RCR OF is defined only when the
masked count is 1; for a count greater than 1 OF is undefined
(Intel SDM). Both interpreters forced OF to False after a multi-bit
shift via set_logic and left OF stale after a multi-bit rotate, so a
later jo/jl/setcc/cmov/pushf silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_lz4_compress_115 as lz4  # noqa: E402
import twap_finish_115 as twap  # noqa: E402

MODULES = (lz4, twap)


def run(mod, hexbytes, rax=0x10, rdx=0x10, rsi=0x10, rbx=0x10):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RDX] = rdx
    machine.regs[mod.RSI] = rsi
    machine.regs[mod.RBX] = rbx
    machine.of = True  # stale/invented value must not survive
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ShiftRotateOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_and_rotate_poison_of_both(self):
        for mod in MODULES:
            # shr rax,2 / shl rax,4 / sar rdx,0xb / rol rax,3 / ror rax,3
            for code in ("48c1e802", "48c1e004", "48c1fa0b",
                         "48c1c003", "48c1c803"):
                m = run(mod, code)
                self.assertIsNone(m.of, (mod.__name__, code))
            m = run(mod, "48c1e802")
            self.assertEqual(m.regs[mod.RAX], 0x4, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)

    def test_condition_and_pushf_on_undefined_of_halt_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e802")  # shr rax,2
            # jo/jno/jl/jge/jle/jg read OF
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            # jb/je do not read OF and still work
            self.assertFalse(m.condition(2), mod.__name__)
            self.assertFalse(m.condition(4), mod.__name__)
            row = mod.decode(
                lambda va, n: bytes.fromhex("9c").ljust(16, b"\x90")[:n],
                0x1000)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)  # pushf

    def test_count_one_and_zero_of_unchanged_both(self):
        for mod in MODULES:
            # shl rax,1 with rax=2**62: result sign set, CF clear, OF set
            m = run(mod, "48d1e0", rax=1 << 62)
            self.assertIs(m.of, True, mod.__name__)
            self.assertTrue(m.condition(0), mod.__name__)  # jo
            # shl rax,0: flags unchanged
            m = run(mod, "48c1e000")
            self.assertIs(m.of, True, mod.__name__)
            # a later cmp restores a defined OF
            m = run(mod, "48c1e802")
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax
            self.assertIs(m.of, False, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)


if __name__ == "__main__":
    unittest.main()
