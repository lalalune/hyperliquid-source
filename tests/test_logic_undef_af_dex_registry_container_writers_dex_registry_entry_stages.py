#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in dex-registry writers/stages (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): dex_registry_container_writers_115 map loop
0x2202220..0x220254f has 11 and/or/xor/test hits (31c9 xor ecx,ecx
at 0x22022d0, 4885c0 test rax,rax at 0x22022e7, 09d1 or ecx,edx at
0x2202302) and seq loop 0x2205280..0x22055af has 11;
dex_registry_entry_stages_115 entry body 0x22877f0..0x2287928 has 5
(31c0 xor eax,eax at 0x2287816, 4885f6 test rsi,rsi at 0x22878ac)
and write-u64 body 0x25e9f10..0x25ea295 has 2. For AND/OR/XOR/TEST,
OF and CF are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Both Machines tracked
zf/cf/sf/of/pf but no AF at all, and neither initialised AF nor
poisoned it on the logic/test paths, so AF was missing/stale as if
defined. add/adc/sub/sbb/cmp, neg and inc/dec define AF; shifts,
mul and tzcnt (AF undefined) poison it too.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import dex_registry_container_writers_115 as writers  # noqa: E402
import dex_registry_entry_stages_115 as stages  # noqa: E402

MODULES = (writers, stages)


def make(mod):
    return mod.Machine(None, set(), {}, {}, set())


class LogicUndefAfDexRegistry(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(make(mod).af, False, mod.__name__)

    def test_logic_test_poison_af(self):
        for mod in MODULES:
            m = make(mod)
            m.alu("add", 0xF, 1, 4)
            self.assertIs(m.af, True, mod.__name__)
            for op in ("xor", "and", "or", "test"):
                m.alu(op, 0xFF, 0x0F, 4)
                self.assertIsNone(m.af, (mod.__name__, op))
                self.assertIs(m.cf, False, (mod.__name__, op))
                self.assertIs(m.of, False, (mod.__name__, op))

    def test_add_sub_cmp_define_af(self):
        for mod in MODULES:
            m = make(mod)
            m.alu("add", 0xE, 1, 4)
            self.assertIs(m.af, False, mod.__name__)
            m.alu("sub", 0x10, 1, 4)
            self.assertIs(m.af, True, mod.__name__)
            m.alu("cmp", 0x11, 1, 4)
            self.assertIs(m.af, False, mod.__name__)

    def test_adc_sbb_carry_in_define_af(self):
        for mod in MODULES:
            m = make(mod)
            m.cf = True
            m.alu("adc", 0xF, 0, 4)
            self.assertIs(m.af, True, mod.__name__)
            m.cf = False
            m.alu("adc", 0xF, 0, 4)
            self.assertIs(m.af, False, mod.__name__)
            m.cf = True
            m.alu("sbb", 0x10, 0, 4)
            self.assertIs(m.af, True, mod.__name__)
            m.cf = False
            m.alu("sbb", 0x10, 0, 4)
            self.assertIs(m.af, False, mod.__name__)

    def test_adc_sbb_unknown_carry_poison_af(self):
        for mod in MODULES:
            for op in ("adc", "sbb"):
                m = make(mod)
                m.cf = None
                with self.assertRaises(mod.Reject, msg=(mod.__name__, op)):
                    m.alu(op, 0xF, 0, 4)
                self.assertIsNone(m.af, (mod.__name__, op))


if __name__ == "__main__":
    unittest.main()
