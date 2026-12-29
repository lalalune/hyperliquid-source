#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in numeric-selector115/ready-identity115 (#115).

For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
interpreters ran the bare evm_amount_scale.Machine, which tracks
cf/zf/sf/of/pf but no AF at all, and neither module initialised AF
nor poisoned it on the logic/test paths (including the xor r,r
shortcut), so AF was missing/stale as if defined. adc/sbb with an
unknown carry-in must likewise poison AF instead of leaving the
previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import numeric_selector115_rust as nonce  # noqa: E402
import ready_identity115_rust as priority  # noqa: E402

RAX = ("r", 0, 8)


def make(cls):
    return cls([], None, {})


CLASSES = (nonce.Machine, priority.Machine)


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
