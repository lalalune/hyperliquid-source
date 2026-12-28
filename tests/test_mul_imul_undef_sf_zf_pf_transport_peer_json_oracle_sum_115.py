#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in transport-peer-json / oracle-sum (#115).

Multiplies occur in the bodies both tools model
(transport_peer_json_115 endpoint body 0x4781f10: 69 c9 47 03 00 00
imul ecx,ecx,0x347 at 0x478201c, 6b c0 64 imul eax,eax,0x64 at
0x4782049; ipv4 body 0x4772bc0: 45 6b d1 64 imul r10d,r9d,0x64 at
0x4772bfd; itoa body 0x4779320: 49 f7 e0 mul r8 at 0x4779353;
re007_oracle_sum_115 body 0x5ab8240: 48 6b c0 70 imul rax,rax,0x70 at
0x5ab8887; body 0x5ab9560: 49 0f af c8 imul rcx,r8 at 0x5ab9644).
For MUL/IMUL only CF/OF are defined; SF/ZF/PF (and AF) are undefined
(Intel SDM). Neither interpreter poisoned SF/ZF/PF, so they kept stale
values from before the multiply and a later je/js/jl/setcc/cmov (or
pushf in transport-peer-json) silently consumed an invented flag value
as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re007_oracle_sum_115 as oracle  # noqa: E402
import transport_peer_json_115 as peer  # noqa: E402

MODULES = (peer, oracle)


def machine(mod):
    m = mod.Machine(None)
    m.sf = m.zf = m.pf = True  # stale values a multiply must not preserve
    return m


class MulImulUndefSfZfPf(unittest.TestCase):
    def test_imul3_poisons_sf_zf_pf_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 4, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x70))
            self.assertEqual(m.regs[1], 7 * 0x70, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_mul_and_imul2_poison_sf_zf_pf_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[0] = 10000
            m.regs[1] = 3
            m.step(mod.Insn(0x1000, 3, "mul", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 30000, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            m = machine(mod)
            m.regs[1] = 5
            m.regs[2] = -2 & 0xFFFFFFFFFFFFFFFF
            m.step(mod.Insn(0x1000, 4, "imul2", ("r", 1), ("r", 2), 8))
            self.assertEqual(m.regs[1], -10 & 0xFFFFFFFFFFFFFFFF,
                             mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_condition_on_undefined_flags_raises_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 4, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x70))
            for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(0), mod.__name__)  # o: OF only
            self.assertTrue(m.condition(1), mod.__name__)   # no
            self.assertFalse(m.condition(2), mod.__name__)  # b: CF only
            self.assertTrue(m.condition(3), mod.__name__)   # ae

    def test_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = machine(mod)
            m.regs[2] = 7
            m.step(mod.Insn(0x1000, 4, "imul3", ("r", 1), ("r", 2), 8,
                            target=0x70))
            m.regs[1] = 5
            m.step(mod.Insn(0x1004, 3, "cmp", ("r", 1), ("r", 1), 8))
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)   # e
            self.assertFalse(m.condition(8), mod.__name__)  # s


if __name__ == "__main__":
    unittest.main()
