#!/usr/bin/env python3
"""Undefined AF after shifts in twap-slice / book-insert-ring (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
twap_slice_115 slice body 0x5a305e0 has 48c1ee35 (shr rsi, 53)
at 0x5a308b6, 48c1fa3f (sar rdx, 63) at 0x5a30924 and 48c1e105
(shl rcx, 5) at 0x5a30a75; book_insert_ring_115 owner body
0x5911890 has c1e105 (shl eax, 5) at 0x59118ee.
For SHL/SHR/SAR with a nonzero masked count, AF is architecturally
undefined (Intel SDM); a zero count leaves every flag unchanged
and rotates do not affect AF. Both interpreters never initialised
AF in Machine (only the ucomis handler wrote it) and their shift
handlers left any previous AF in place, so stale/uninitialised
state survived as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import twap_slice_115 as slice_  # noqa: E402
import book_insert_ring_115 as book  # noqa: E402

MODULES = (slice_, book)


def step(mod, machine, code):
    raw = bytes.fromhex(code).ljust(16, b"\x90")
    ins = mod.decode(lambda va, n: raw[:n], 0x1000)
    machine.step(ins)
    return machine


def machine(mod, value=0x8000000000000001):
    m = mod.Machine(None)
    m.regs[mod.RAX] = value
    m.regs[mod.RCX] = 4
    m.regs[mod.RDX] = value
    m.regs[mod.RSI] = value
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.af = True
    return m


class ShiftUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_shl_shr_sar_poison_af(self):
        for mod in MODULES:
            for code in ("48c1ee35",   # shr rsi, 53 (pinned, slice)
                         "48c1fa3f",   # sar rdx, 63 (pinned, slice)
                         "48c1e105",   # shl rcx, 5 (pinned, slice)
                         "c1e105",     # shl eax, 5 (pinned, book)
                         "48c1e003",   # shl rax, 3
                         "48d3e0"):    # shl rax, cl (cl=4)
                m = step(mod, machine(mod), code)
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_zero_count_and_rotate_keep_af(self):
        for mod in MODULES:
            m = step(mod, machine(mod), "48c1e000")  # shl rax, 0
            self.assertIs(m.af, True, mod.__name__)
        # Only twap_slice decodes rotates; book_insert_ring halts on them.
        m = step(slice_, machine(slice_), "48c1c003")  # rol rax, 3
        self.assertIs(m.af, True)

    def test_add_cmp_define_af_after_shift(self):
        for mod in MODULES:
            m = machine(mod, value=1)
            step(mod, m, "48c1e001")       # shl rax, 1 -> af poisoned
            self.assertIsNone(m.af, mod.__name__)
            m.regs[mod.RAX] = 1
            step(mod, m, "4883c00f")       # add rax, 15: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod, value=0x10), "4883f801")  # cmp 1
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod, value=0x11), "4883f801")
            self.assertIs(m.af, False, mod.__name__)


if __name__ == "__main__":
    unittest.main()
