#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re11-context-memory-log / re11-storage-account-extcodecopy (#115).

Logic ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re11_context_memory_log115 CALLDATALOAD
0x2997a50..0x2997b61 has 10 and/or/xor/test hits (e.g. 4885c9 test
rcx,rcx at 0x2997a54, 31c9 xor ecx,ecx at 0x2997ac9) and POP
0x2995df0..0x2995e06 has 2 hits (4885c0 test rax,rax at 0x2995df4);
re11_storage_account_extcodecopy115 EXTCODECOPY 0x298fca0..0x2990193
has 19 hits (e.g. 83e61f and esi,0x1f at 0x298fd6e, 4885db test
rbx,rbx at 0x298fda1) and SLOAD 0x2993ff0..0x2994402 has 27 hits.
For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from
the result and AF is architecturally undefined (Intel SDM). Both
evaluators tracked cf/zf/sf/of/pf but no AF at all, and neither
initialised AF nor poisoned it on the logic/test paths, so AF was
missing/stale as if defined. adc/sbb with an unknown carry-in must
likewise poison AF instead of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re11_context_memory_log115 as ctxlog  # noqa: E402
import re11_storage_account_extcodecopy115 as extcode  # noqa: E402


class LogicUndefAf:
    mod = None

    def make(self):
        return self.mod.Machine(None)

    def test_af_initialised(self):
        self.assertIs(self.make().af, False)

    def test_logic_poison_af(self):
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.flags_logic(0xFF, 32)
        self.assertIsNone(m.af)

    def test_add_sub_define_af(self):
        m = self.make()
        m.flags_add(0xE, 1, 32)
        self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 32)
        self.assertIs(m.af, True)
        m.flags_sub(0x11, 1, 32)
        self.assertIs(m.af, False)

    def test_adc_sbb_unknown_carry_poison_af(self):
        m = self.make()
        m.flags_add(0xF, 1, 32)
        self.assertIs(m.af, True)
        m.cf = None
        m.flags_adc(0xE, 0, 32)
        self.assertIsNone(m.af)
        m.cf = None
        m.flags_sbb(0x10, 0, 32)
        self.assertIsNone(m.af)
        m.cf = True
        m.flags_adc(0xF, 0, 32)
        self.assertIs(m.af, True)
        m.cf = True
        m.flags_sbb(0x10, 0, 32)
        self.assertIs(m.af, True)


class ContextMemoryLogLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = ctxlog


class StorageAccountExtcodecopyLogicUndefAf(LogicUndefAf, unittest.TestCase):
    mod = extcode


if __name__ == "__main__":
    unittest.main()
