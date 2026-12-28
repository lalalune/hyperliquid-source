#!/usr/bin/env python3
"""SHL/SHR/SAR undefined OF in consensus-block-batch / consensus-round-floor (#115).

Multi-bit shifts occur in the bodies both tools model
(consensus_block_batch_115 body 0x2705af0: 41 c1 e5 05 shl r13d,5 at
0x2705c3a, 48 c1 e6 05 shl rsi,5 at 0x2705e04, 48 c1 e0 03 shl rax,3 at
0x2705eba; consensus_round_floor_115 body 0x294acb0: 48 c1 e8 04
shr rax,4 at 0x294ace2, 41 c1 e4 05 shl r12d,5 at 0x294ada3,
48 c1 ea 05 shr rdx,5 at 0x294af78, 48 c1 ea 08 shr rdx,8 at 0x294b173).
For SHL/SHR/SAR, CF/SF/ZF/PF are defined for a nonzero masked count
and OF is defined only for a count of 1; for a multi-bit shift OF is
undefined (Intel SDM). Both interpreters ran set_logic (clearing OF)
and only set OF for count 1, so a multi-bit shift left OF as a
defined-looking False and a later jo/jl/setcc/cmov silently consumed
an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_block_batch_115 as batch  # noqa: E402
import consensus_round_floor_115 as floor  # noqa: E402

MODULES = (batch, floor)


def run(mod, hexbytes, rax=1):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.of = True   # value a multi-bit shift must not define away
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ShiftOfUndef(unittest.TestCase):
    def test_multi_bit_shifts_poison_of_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e005")  # shl rax,5
            self.assertEqual(m.regs[mod.RAX], 32, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "48c1e80b", rax=0x8000000000000000)  # shr rax,11
            self.assertEqual(m.regs[mod.RAX], 0x10000000000000, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "48c1f80d", rax=0x8000000000000000)  # sar rax,13
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "c1e005")  # shl eax,5 (32-bit)
            self.assertIsNone(m.of, mod.__name__)

    def test_count_one_and_zero_of_defined_both(self):
        for mod in MODULES:
            m = run(mod, "48d1e0", rax=0x4000000000000000)  # shl rax,1
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)  # MSB(result) != CF
            m = run(mod, "48d1e8", rax=0x8000000000000000)  # shr rax,1
            self.assertIs(m.of, True, mod.__name__)  # original MSB
            m = run(mod, "48d1f8", rax=0x8000000000000000)  # sar rax,1
            self.assertIs(m.of, False, mod.__name__)
            m = run(mod, "48c1e000", rax=7)  # shl rax,0: flags untouched
            self.assertIs(m.of, True, mod.__name__)
            self.assertEqual(m.regs[mod.RAX], 7, mod.__name__)

    def test_condition_on_undefined_of_halts_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e005")  # shl rax,5
            # jo/jno/jl/jge/jle/jg read OF
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(2), mod.__name__)   # jb: CF only
            self.assertTrue(m.condition(3), mod.__name__)    # jae: CF only
            self.assertFalse(m.condition(8), mod.__name__)   # js: SF only
            self.assertTrue(m.condition(11), mod.__name__)   # jnp: PF only

    def test_cmp_restores_defined_of_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e005")
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax restores OF
            self.assertIs(m.of, False, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)  # jo


if __name__ == "__main__":
    unittest.main()
