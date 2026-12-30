#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re009/re21 tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re009_vec_writer_serializers_115 bodies
0x4787e90..0x4787f1e (3 hits: 4d85c0 test r8,r8, 31ff xor edi,edi),
0x4779320..0x4779462 (80ca30 or dl,0x30), 0x4778320..0x4778548 (4 hits:
4584ed test r13b,r13b, 83e00f and eax,0xf) and 0x47789c0..0x477916e
(3 hits: 84d2 test dl,dl, 4531ed xor r13d,r13d);
re21_journal_account_ops115 lookup 0x3ed7e80..0x3ed7f94 (15 hits:
48334f20 xor rcx,[rdi+0x20], 31ff xor edi,edi), transfer
0x4322860..0x4322cfc (26 hits: 4885c0 test rax,rax, 83f00f xor
eax,0xf), set-code 0x4323110..0x432326f (4 hits) and create
0x43234e0..0x432386e (10 hits: 0c81 or al,0x81, 4180e501 and
r13b,1).  For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are
set from the result and AF is architecturally undefined (Intel SDM).
Both Mach evaluators inherit a base Machine that tracks ZF/SF/CF/OF
but no AF at all, and neither initialised AF nor poisoned it on the
logic/test paths, so AF was missing/stale as if defined.
add/adc/sub/sbb/cmp define AF; adc/sbb with an undefined carry
poison AF and are rejected.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re009_vec_writer_serializers_115 as vec_writer  # noqa: E402
import re21_journal_account_ops115 as journal  # noqa: E402

MODULES = (vec_writer, journal)


def mach(mod):
    return mod.Mach(object())


class LogicUndefAfRe009VecWriterRe21Journal(unittest.TestCase):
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
