#!/usr/bin/env python3
"""Shift OF undefined for count > 1 in qty-map-entry / twap-advance (#115).

Multi-bit shifts occur in the named bodies of both tools
(qty_map_entry_115 body 0x3cd7640: 48 c1 e0 04 shl rax,4 at 0x3cd78a0,
body 0x4554cb0: c1 e8 1f shr eax,0x1f at 0x4554dc2;
twap_advance_115 body 0x5a145d0: 48 c1 ee 3f shr rsi,0x3f at
0x5a1479f, 48 c1 ea 0d shr rdx,0xd at 0x5a147a3, body 0x4da6d70:
48 c1 e3 05 shl rbx,5 at 0x4da6e17).
For SHL/SHR/SAR (and ROL/ROR/RCL/RCR) OF is defined only when the
masked count is 1; for a count greater than 1 OF is undefined
(Intel SDM). Both interpreters forced OF to False after a multi-bit
shift via set_logic (twap-advance also left OF stale after a
multi-bit rotate), so a later jo/jl/setcc/cmov/pushf silently
consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import qty_map_entry_115 as qty  # noqa: E402
import twap_advance_115 as twap  # noqa: E402

MODULES = (qty, twap)


def run(mod, hexbytes, rax=0x10, rdx=0x10, rsi=0x10, rbx=0x10):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RDX] = rdx
    machine.regs[mod.RSI] = rsi
    machine.regs[mod.RBX] = rbx
    machine.of = True  # stale/invented value must not survive
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_poisons_of_both(self):
        for mod in MODULES:
            # shl rax,4 / shr eax,0x1f / sar rdx,0x3f / shr rsi,0x35
            for code in ("48c1e004", "c1e81f", "48c1fa3f", "48c1ee35"):
                m = run(mod, code)
                self.assertIsNone(m.of, (mod.__name__, code))
            m = run(mod, "48c1e004")
            self.assertEqual(m.regs[mod.RAX], 0x100, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)

    def test_condition_and_pushf_on_undefined_of_halt_both(self):
        for mod in MODULES:
            m = run(mod, "48c1e004")  # shl rax,4
            # jo/jno/jl/jge/jle/jg read OF
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            # jb/je/js/jp do not read OF and still work
            self.assertFalse(m.condition(2), mod.__name__)
            self.assertFalse(m.condition(4), mod.__name__)
            row = mod.decode(
                lambda va, n: bytes.fromhex("9c").ljust(16, b"\x90")[:n],
                0x1000)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)  # pushf

    def test_count_one_and_zero_of_unchanged_both(self):
        for mod in MODULES:
            # shl rax,1 with rax=2**62: result sign set, CF clear, OF set
            m = run(mod, "48d1e0", rax=1 << 62)
            self.assertIs(m.of, True, mod.__name__)
            self.assertTrue(m.condition(0), mod.__name__)  # jo
            # shl rax,0: flags unchanged
            m = run(mod, "48c1e000")
            self.assertIs(m.of, True, mod.__name__)
            # a later cmp restores a defined OF
            m = run(mod, "48c1e004")
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax
            self.assertIs(m.of, False, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)

    def test_multi_bit_rotate_poisons_of_twap(self):
        m = run(twap, "48c1c003")  # rol rax,3
        self.assertIsNone(m.of)
        self.assertEqual(m.regs[twap.RAX], 0x80)


if __name__ == "__main__":
    unittest.main()
