#!/usr/bin/env python3
"""SHL/SHR/SAR/ROL undefined OF in ledger-maps / ledger-push (#115).

Multi-bit shifts/rotates occur in the bodies both tools model
(ledger_maps_115 hasher 0x4717440: 48 c1 e7 38 shl rdi,56 at
0x47174be, 48 c1 c2 0d rol rdx,13 at 0x47174e0, 48 c1 c0 20 rol
rax,32 at 0x47174f1; probe 0x3ee6280: 48 c1 e8 39 shr rax,57 at
0x3ee6287; ledger_push_115 push 0x3ec8b70: 48 c1 e9 39 shr rcx,57
at 0x3ec8cba, 48 c1 e0 03 shl rax,3 at 0x3ec8cda).
For SHL/SHR/SAR, CF/SF/ZF/PF are defined for a nonzero masked count
and OF is defined only for a count of 1; for ROL, CF is defined and
OF is likewise defined only for a count of 1. For a count above 1
OF is undefined (Intel SDM). Both interpreters only set OF for
count 1 and otherwise left the stale OF in place, so a later
jo/jl/setcc/cmov silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ledger_maps_115 as maps  # noqa: E402
import ledger_push_115 as push  # noqa: E402

MODULES = (maps, push)


def run(mod, hexbytes, rax=1):
    code = bytes.fromhex(hexbytes) + b"\xc3"  # ret
    insns = [mod.decode_one(code, 0, 0x1000)]
    insns.append(mod.decode_one(code, insns[0].size, 0x1000 + insns[0].size))
    machine = mod.Machine(None, insns)
    machine.regs[0] = rax
    machine.of = True   # stale value a multi-bit shift must not preserve
    machine.run(0x1000)
    return machine


class ShiftRotateOfUndef(unittest.TestCase):
    def test_multi_bit_shifts_poison_of_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e005")  # shl rax,5
            self.assertEqual(m.regs[0], 32, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "48c1e839", rax=0x8000000000000000)  # shr rax,57
            self.assertEqual(m.regs[0], 0x40, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "48c1f80d", rax=0x8000000000000000)  # sar rax,13
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "c1e005")  # shl eax,5 (32-bit)
            self.assertIsNone(m.of, mod.__name__)

    def test_multi_bit_rol_poisons_of_both(self):
        for mod in MODULES:
            m = run(mod, "48c1c00d", rax=1)  # rol rax,13
            self.assertEqual(m.regs[0], 0x2000, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)

    def test_count_one_and_zero_of_defined_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e001", rax=0x4000000000000000)  # shl rax,1
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)  # MSB(result) != CF
            m = run(mod, "48c1e801", rax=0x8000000000000000)  # shr rax,1
            self.assertIs(m.of, True, mod.__name__)  # original MSB
            m = run(mod, "48c1f801", rax=0x8000000000000000)  # sar rax,1
            self.assertIs(m.of, False, mod.__name__)
            m = run(mod, "48c1c001", rax=0x8000000000000000)  # rol rax,1
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)  # MSB(result) != CF
            m = run(mod, "48c1e000", rax=7)  # shl rax,0: flags untouched
            self.assertIs(m.of, True, mod.__name__)
            self.assertEqual(m.regs[0], 7, mod.__name__)

    def test_cond_on_undefined_of_raises_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e005")  # shl rax,5
            for name in ("o", "no", "l", "ge", "le", "g"):
                with self.assertRaises(mod.Unmodelled,
                                       msg="%s cc=%s" % (mod.__name__, name)):
                    m.cond(name)
            self.assertFalse(m.cond("b"), mod.__name__)    # CF only
            self.assertTrue(m.cond("ae"), mod.__name__)    # CF only
            self.assertFalse(m.cond("s"), mod.__name__)    # SF only
            self.assertTrue(m.cond("np"), mod.__name__)   # PF only


if __name__ == "__main__":
    unittest.main()
