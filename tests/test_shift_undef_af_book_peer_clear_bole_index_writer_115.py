#!/usr/bin/env python3
"""Undefined AF after shifts in book-peer-clear / bole-index-writer (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
book_peer_clear_115 ring-users body 0x57f7bd0 has 48d1eb
(shr rbx, 1) at 0x57f7c96 and ring-orders body 0x57fbf50 has
49d1e9 (shr r9, 1) at 0x57fbfb6; bole_index_writer_115 accrue
body 0x36a0200 has c1ff0d (sar edi, 13) at 0x36a04c9 and
48c1ef27 (shr rdi, 39) at 0x36a04e9, refresh body 0x369a480 has
c1e703 (shl edi, 3) at 0x369a72c.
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
import bole_index_writer_115 as bole  # noqa: E402
import book_peer_clear_115 as book  # noqa: E402

MODULES = (book, bole)


def step(mod, machine, code):
    raw = bytes.fromhex(code).ljust(16, b"\x90")
    ins = mod.decode(lambda va, n: raw[:n], 0x1000)
    machine.step(ins)
    return machine


def machine(mod, value=0x8000000000000001):
    m = mod.Machine(None)
    m.regs[mod.RAX] = value
    m.regs[mod.RBX] = value
    m.regs[mod.RCX] = 4
    m.regs[mod.RDX] = value
    m.regs[mod.RDI] = value
    m.regs[9] = value
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.af = True
    return m


class ShiftUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_shl_shr_sar_poison_af(self):
        for mod in MODULES:
            for code in ("48d1eb",     # shr rbx, 1 (pinned, ring-users)
                         "49d1e9",     # shr r9, 1 (pinned, ring-orders)
                         "c1ff0d",     # sar edi, 13 (pinned, accrue)
                         "48c1ef27",   # shr rdi, 39 (pinned, accrue)
                         "c1e703",     # shl edi, 3 (pinned, refresh)
                         "48c1e003",   # shl rax, 3
                         "48d3e0"):    # shl rax, cl (cl=4)
                m = step(mod, machine(mod), code)
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_zero_count_and_rotate_keep_af(self):
        for mod in MODULES:
            m = step(mod, machine(mod), "48c1e000")  # shl rax, 0
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod), "48c1c003")  # rol rax, 3
            self.assertIs(m.af, True, mod.__name__)

    def test_shld_shrd_poison_af_nonzero_keep_zero(self):
        # AF is also undefined after SHLD/SHRD with a nonzero count
        # (Intel SDM); a zero count leaves every flag unchanged.
        for mod in MODULES:
            for code in ("480fa4d803",  # shld rax, rbx, 3
                         "480facd803",  # shrd rax, rbx, 3
                         "480fa5d8",    # shld rax, rbx, cl (cl=4)
                         "480fadd8"):   # shrd rax, rbx, cl (cl=4)
                m = step(mod, machine(mod), code)
                self.assertIsNone(m.af, (mod.__name__, code))
            for code in ("480fa4d800",  # shld rax, rbx, 0
                         "480facd800"):  # shrd rax, rbx, 0
                m = step(mod, machine(mod), code)
                self.assertIs(m.af, True, (mod.__name__, code))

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
