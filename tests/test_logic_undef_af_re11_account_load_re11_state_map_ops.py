#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re11 account-load/state-map tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re11_account_load115 bodies 0x4323870..0x4323f10 and
0x5463980..0x5463f8a have 28 and/or/xor/test hits each (4885f6 test
rsi,rsi, 31d2 xor edx,edx, 4108c6 or r14b,al) and 0x433c700..0x433c823
has 5 (85c0 test eax,eax); re11_state_map_ops115 probe bodies
0x3ed7040..0x3ed71a8 / 0x4ef78b0..0x4ef7a18 have 11 xor hits each
(4831f8 xor rax,rdi, 31ff xor edi,edi), 0x4ef7e50..0x4ef7fad has 12
and the caller 0x54793e0..0x5479634 has 12 (4c21e6 and rsi,r12,
85ff test edi,edi). For AND/OR/XOR/TEST, OF and CF are cleared,
SF/ZF/PF are set from the result and AF is architecturally undefined
(Intel SDM). Both Mach evaluators inherit the re11_access_list115
Machine, which tracks ZF/SF/CF/PF (Mach adds OF) but no AF at all, and
neither initialised AF nor poisoned it on the logic/test paths, so AF
was missing/stale as if defined. add/adc/sub/sbb/cmp define AF;
adc/sbb with an undefined carry poison AF and are rejected.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re11_account_load115 as account_load  # noqa: E402
import re11_state_map_ops115 as state_map  # noqa: E402

MODULES = (account_load, state_map)


def mach(mod):
    return mod.Mach(object())


class LogicUndefAfRe11AccountLoadStateMap(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mach(mod).af, False, mod.__name__)

    def test_logic_poison_af(self):
        for mod in MODULES:
            m = mach(mod)
            m.flags_add(0xF, 1, 32)
            self.assertIs(m.af, True, mod.__name__)
            m.flags_logic(0xF & 0xF, 32)  # and/test result path
            self.assertIsNone(m.af, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)

    def test_add_sub_define_af(self):
        for mod in MODULES:
            m = mach(mod)
            m.flags_add(0xE, 1, 32)
            self.assertIs(m.af, False, mod.__name__)
            m.flags_add(0xF, 1, 32)
            self.assertIs(m.af, True, mod.__name__)
            m.flags_sub(0x10, 1, 32)
            self.assertIs(m.af, True, mod.__name__)
            m.flags_sub(0x11, 1, 32)
            self.assertIs(m.af, False, mod.__name__)

    def test_adc_sbb_define_af_with_carry_in(self):
        for mod in MODULES:
            m = mach(mod)
            m.cf = True
            m.flags_adc(0xF, 0, 32)
            self.assertIs(m.af, True, mod.__name__)
            m.cf = False
            m.flags_adc(0xF, 0, 32)
            self.assertIs(m.af, False, mod.__name__)
            m.cf = True
            m.flags_sbb(0x10, 0, 32)
            self.assertIs(m.af, True, mod.__name__)
            m.cf = False
            m.flags_sbb(0x10, 0, 32)
            self.assertIs(m.af, False, mod.__name__)

    def test_adc_sbb_unknown_carry_poison_af_and_reject(self):
        for mod in MODULES:
            for name in ("flags_adc", "flags_sbb"):
                m = mach(mod)
                m.cf = None
                with self.assertRaises(mod.ToolError, msg=(mod.__name__, name)):
                    getattr(m, name)(0x10, 0, 32)
                self.assertIsNone(m.af, (mod.__name__, name))


if __name__ == "__main__":
    unittest.main()
