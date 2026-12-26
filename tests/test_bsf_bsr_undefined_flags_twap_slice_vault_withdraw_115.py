#!/usr/bin/env python3
"""BSF/BSR define only ZF; CF/OF/SF/PF are undefined (#115).

twap_slice_115 and vault_withdraw_gate_115 set ZF and the destination
but left CF/OF/SF/PF at whatever the previous instruction produced,
so `bsf eax,ecx; setb dl` reported the stale carry from before the
scan even though Intel SDM leaves CF undefined after BSF/BSR. The
scans now poison CF/OF/SF/PF, condition reads (jcc/setcc/cmov)
refuse a poisoned flag, and adc/sbb/rcl/rcr refuse to consume an
undefined CF instead of guessing. ZF stays defined and readable,
and a zero source still leaves the destination unchanged.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_slice_115 as slice_mod  # noqa: E402
import vault_withdraw_gate_115 as gate_mod  # noqa: E402

ENTRY = 0x1000
RAX, RCX, RDX, RSP = 0, 1, 2, 4
MODULES = (slice_mod, gate_mod)


def run(mod, raw, regs=None, flags=None):
    code = bytes(raw) + b"\x90" * 16
    m = mod.Machine(object())
    m.regs[RSP] = mod.STACK_TOP - 0x100
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    for name, value in (flags or {}).items():
        setattr(m, name, value)
    pc = ENTRY
    while pc < ENTRY + len(raw):
        row = mod.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], pc)
        pc = m.step(row)
    return m


class BsfBsrUndefinedFlagsTests(unittest.TestCase):
    def test_bsf_result_and_zf_defined_but_cf_read_refused(self):
        for mod in MODULES:
            # bsf eax,ecx (ecx=0b1000) -> eax=3, ZF=0; sete dl reads ZF
            m = run(mod, [0x0F, 0xBC, 0xC1, 0x0F, 0x94, 0xC2],
                    regs={RCX: 0b1000}, flags={"cf": True, "zf": True})
            self.assertEqual(m.regs[RAX], 3)
            self.assertEqual(m.regs[RDX] & 0xFF, 0)
            # bsf eax,ecx; setb dl must not report the stale CF=1
            with self.assertRaises(mod.Halt):
                run(mod, [0x0F, 0xBC, 0xC1, 0x0F, 0x92, 0xC2],
                    regs={RCX: 0b1000}, flags={"cf": True})

    def test_bsr_zero_keeps_destination_and_sets_zf(self):
        for mod in MODULES:
            # bsr eax,ecx (ecx=0) -> eax unchanged, ZF=1; sete dl -> 1
            m = run(mod, [0x0F, 0xBD, 0xC1, 0x0F, 0x94, 0xC2],
                    regs={RAX: 0x1234, RCX: 0}, flags={"zf": False})
            self.assertEqual(m.regs[RAX], 0x1234)
            self.assertEqual(m.regs[RDX] & 0xFF, 1)
            # bsr eax,ecx; seto/sets/setp dl -- OF/SF/PF undefined
            for setcc in (0x90, 0x98, 0x9A):
                with self.assertRaises(mod.Halt):
                    run(mod, [0x0F, 0xBD, 0xC1, 0x0F, setcc, 0xC2],
                        regs={RCX: 0b1010},
                        flags={"of": True, "sf": True, "pf": True})

    def test_adc_and_rcl_refuse_undefined_cf(self):
        for mod in MODULES:
            # bsr eax,ecx; adc eax,0 -- CF undefined, must Halt
            with self.assertRaises(mod.Halt):
                run(mod, [0x0F, 0xBD, 0xC1, 0x83, 0xD0, 0x00],
                    regs={RCX: 1}, flags={"cf": True})
            # bsf eax,ecx; rcl eax,1 -- CF undefined, must Halt
            with self.assertRaises(mod.Halt):
                run(mod, [0x0F, 0xBC, 0xC1, 0xD1, 0xD0],
                    regs={RCX: 1}, flags={"cf": True})

    def test_defined_flags_control_still_readable(self):
        for mod in MODULES:
            # cmp eax,ecx (1 vs 2) sets CF=1; setb dl -> 1
            m = run(mod, [0x39, 0xC8, 0x0F, 0x92, 0xC2],
                    regs={RAX: 1, RCX: 2})
            self.assertEqual(m.regs[RDX] & 0xFF, 1)
            # bsf eax,ecx; cmp eax,3; sete dl -> ZF redefined by cmp
            m = run(mod, [0x0F, 0xBC, 0xC1, 0x83, 0xF8, 0x03,
                          0x0F, 0x94, 0xC2], regs={RCX: 0b1000})
            self.assertEqual(m.regs[RDX] & 0xFF, 1)


if __name__ == "__main__":
    unittest.main()
