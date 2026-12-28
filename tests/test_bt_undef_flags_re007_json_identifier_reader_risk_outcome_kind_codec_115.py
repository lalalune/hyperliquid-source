#!/usr/bin/env python3
"""BT undefined flags in re007-json-identifier-reader / risk-outcome-kind (#115).

BT occurs in the bodies both tools model (re007 FN 0x1e201f0: 4c 0f a3 c7
bt at 0x1e20232, FN 0x1def7c0: 49 0f a3 f4 bt at 0x1def809; risk-outcome
FN 0x1debf40: 49 0f a3 f4 bt at 0x1debf89, FN 0x1e21040: 4c 0f a3 c7 bt
at 0x1e21082). BT defines CF only; OF/SF/ZF are undefined (Intel SDM).
Both standalone Machine evaluators left OF/SF/ZF stale after bt, so a
later je/jle/jg silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re007_json_identifier_reader_115 as re007  # noqa: E402
import risk_outcome_kind_codec_115 as risk  # noqa: E402

MODULES = (re007, risk)
BASE = 0x400000
BT = bytes.fromhex("480fa3c7")  # bt rdi, rax
RET = b"\xc3"


class FakeImage:
    def __init__(self, code):
        self.code = code + b"\x90" * 32
        self.cache = {}
        self.icache = {}

    def read(self, va, n):
        off = va - BASE
        return self.code[off:off + n]


def run(mod, code, rax=3, rdi=0b1000):
    m = mod.Machine(FakeImage(code), {})
    m.regs[0] = rax  # bit index
    m.regs[7] = rdi  # tested value
    m.sf = m.zf = m.of = True  # stale values bt must not preserve
    m.run(BASE)
    return m


class BtUndefFlags(unittest.TestCase):
    def test_bt_poisons_of_sf_zf_keeps_cf(self):
        for mod in MODULES:
            m = run(mod, BT + RET)
            self.assertIs(m.cf, True, mod.__name__)
            for flag in ("of", "sf", "zf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run(mod, BT + RET, rax=2)
            self.assertIs(m.cf, False, mod.__name__)

    def test_jcc_reading_undefined_flag_rejected(self):
        for mod in MODULES:
            for jcc in ("7400", "7500", "7600", "7700", "7e00", "7f00"):
                with self.assertRaises(mod.Reject, msg=(mod.__name__, jcc)):
                    run(mod, BT + bytes.fromhex(jcc) + RET)

    def test_jb_jae_still_use_defined_cf(self):
        for mod in MODULES:
            run(mod, BT + bytes.fromhex("7200") + RET)  # jb, cf=1
            run(mod, BT + bytes.fromhex("7300") + RET, rax=2)  # jae, cf=0

    def test_cmp_restores_flags(self):
        for mod in MODULES:
            # bt; cmp rax, rax (48 39 c0); je +0; ret
            m = run(mod, BT + bytes.fromhex("4839c0") + bytes.fromhex("7400") + RET)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)

    def test_inc_restores_flags_preserves_cf(self):
        for mod in MODULES:
            # bt; inc rax (48 ff c0); ret
            m = run(mod, BT + bytes.fromhex("48ffc0") + RET)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)


if __name__ == "__main__":
    unittest.main()
