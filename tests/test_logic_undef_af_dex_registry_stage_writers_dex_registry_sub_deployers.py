#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in dex-registry stage/sub-deployers (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): dex_registry_stage_writers_115 key stage
0x2296160..0x229629f has 4 and/or/xor/test hits (4885db test rbx,rbx
at 0x22961ca, 4531e4 xor r12d,r12d at 0x22961cf), end stage
0x22999e0..0x2299b24 has 7 and write-u64 0x25e9f10..0x25ea295 has 2;
dex_registry_sub_deployers_115 element writer 0x22927f0..0x22929b5
has 6 (4531f6 xor r14d,r14d at 0x22928fd, 4885c0 test rax,rax at
0x2292921) and its copies 0x41c2c30 / 0x5312380 have 6 each. For
AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both Machines
tracked zf/cf/sf/of/pf but no AF at all, and neither initialised AF
nor poisoned it on the logic/test paths, so AF was missing/stale as
if defined. add/sub/sbb/cmp, neg and inc/dec define AF; sbb with an
undefined carry poisons AF and is rejected (adc is already rejected
by run()); shifts/rotates, mul and tzcnt (AF undefined) poison it.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import dex_registry_stage_writers_115 as stage  # noqa: E402
import dex_registry_sub_deployers_115 as sub  # noqa: E402

MODULES = (stage, sub)


def make(mod):
    return mod.Machine(None, set(), {}, {}, set())


class LogicUndefAfDexRegistryStageSub(unittest.TestCase):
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

    def test_add_sub_cmp_sbb_define_af(self):
        for mod in MODULES:
            m = make(mod)
            m.alu("add", 0xE, 1, 4)
            self.assertIs(m.af, False, mod.__name__)
            m.alu("sub", 0x10, 1, 4)
            self.assertIs(m.af, True, mod.__name__)
            m.alu("cmp", 0x11, 1, 4)
            self.assertIs(m.af, False, mod.__name__)
            m.cf = True
            m.alu("sbb", 0x10, 0, 4)
            self.assertIs(m.af, True, mod.__name__)
            m.cf = False
            m.alu("sbb", 0x10, 0, 4)
            self.assertIs(m.af, False, mod.__name__)

    def test_sbb_unknown_carry_poison_af_and_reject(self):
        for mod in MODULES:
            m = make(mod)
            m.cf = None
            with self.assertRaises(mod.Reject, msg=mod.__name__):
                m.alu("sbb", 0x10, 0, 4)
            self.assertIsNone(m.af, mod.__name__)


if __name__ == "__main__":
    unittest.main()
