#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in transport-fmt-template/checksum-selector2 (#115).

Logic ops occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): transport_fmt_template_115 fmt body 0x1680500..0x16806c0
has f6c301 (test bl,1) at 0x168051a, 84c0 (test al,al) at 0x1680528 and
31d2 (xor edx,edx) at 0x16805f4 (19 logic/test hits);
checksum_selector2_rust body 0x61da8b0..0x61daa52 has 4885ff
(test rdi,rdi) at 0x61da8bb, 4883e0f0 (and rax,-16) at 0x61da952 and
31d0 (xor eax,edx) at 0x61daa35 (8 hits). For AND/OR/XOR/TEST, OF and
CF are cleared, SF/ZF/PF are set from the result and AF is
architecturally undefined (Intel SDM). Both interpreters subclass
evm_amount_scale.Machine, which tracks cf/zf/sf/of/pf but no AF at
all, and neither subclass initialised AF nor poisoned it on the
logic/test paths, so AF was missing/stale as if defined. adc/sbb with
an unknown carry-in must likewise poison AF instead of leaving the
previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import checksum_selector2_rust as checksum  # noqa: E402
import transport_fmt_template_115 as transport  # noqa: E402

RAX = ("r", 0, 8)


def make(cls):
    return cls([], None, {})


CLASSES = (transport.Machine, checksum.HashMachine)


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for cls in CLASSES:
            self.assertIs(make(cls).af, False, cls.__name__)

    def test_and_or_xor_test_poison_af(self):
        for cls in CLASSES:
            for name in ("i_and", "i_or", "i_xor", "i_test"):
                m = make(cls)
                m.setreg(0, 0xF0)
                m.af = True
                getattr(m, name)([RAX, ("i", 0x0F)])
                self.assertIsNone(m.af, (cls.__name__, name))
                self.assertIs(m.cf, False, (cls.__name__, name))
                self.assertIs(m.of, False, (cls.__name__, name))
            m = make(cls)  # xor r,r shortcut bypasses logic()
            m.setreg(0, 0xF0)
            m.af = True
            m.i_xor([RAX, RAX])
            self.assertIsNone(m.af, cls.__name__)

    def test_add_cmp_define_af_after_logic(self):
        for cls in CLASSES:
            m = make(cls)
            m.setreg(0, 5)
            m.i_xor([RAX, ("i", 5)])
            self.assertIsNone(m.af, cls.__name__)
            m.setreg(0, 1)
            m.i_add([RAX, ("i", 15)])  # nibble carry
            self.assertIs(m.af, True, cls.__name__)
            m.setreg(0, 0x10)
            m.i_cmp([RAX, ("i", 1)])  # nibble borrow
            self.assertIs(m.af, True, cls.__name__)
            m.setreg(0, 0x11)
            m.i_cmp([RAX, ("i", 1)])  # no borrow
            self.assertIs(m.af, False, cls.__name__)
            m.setreg(0, 0)
            m.cf = True
            m.i_adc([RAX, ("i", 15)])  # carry-in: nibble carry
            self.assertIs(m.af, True, cls.__name__)
            m.setreg(0, 0x10)
            m.cf = True
            m.i_sbb([RAX, ("i", 0)])  # carry-in: nibble borrow
            self.assertIs(m.af, True, cls.__name__)

    def test_adc_sbb_unknown_carry_poison_af(self):
        for cls in CLASSES:
            for name in ("i_adc", "i_sbb"):
                m = make(cls)
                m.setreg(0, 1)
                m.af = True
                m.cf = None  # unknown carry-in
                with self.assertRaises(Exception, msg=(cls.__name__, name)):
                    getattr(m, name)([RAX, ("i", 1)])
                self.assertIsNone(m.af, (cls.__name__, name))


if __name__ == "__main__":
    unittest.main()
