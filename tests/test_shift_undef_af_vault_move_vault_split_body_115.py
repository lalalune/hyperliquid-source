#!/usr/bin/env python3
"""Undefined AF after shifts in vault-move / vault-split-body (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
vault_move_115 core 0x44ae810..0x44af2e1 has 48c1f93f (sar rcx, 63)
at 0x44aeb60 and 48c1f83f (sar rax, 63) at 0x44af16d/0x44af1c3;
vault_split_body115 entry 0x44af2f0..0x44b04b6 has 49c1f93f
(sar r9, 63) at 0x44af5e1 and 48c1f83f (sar rax, 63) at
0x44b0348/0x44b0447, and its deque search 0x45578e0 has 49c1e403
(shl r12, 3) at 0x4557978.
For SHL/SHR/SAR/SHLD/SHRD with a nonzero masked count, AF is
architecturally undefined (Intel SDM); a zero count leaves every
flag unchanged and rotates do not affect AF. Neither interpreter
initialised AF in Machine and their shift handlers left any
previous AF in place, so stale or uninitialised state survived
as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import vault_move_115 as move  # noqa: E402
import vault_split_body115 as split  # noqa: E402


class _Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return self._code.ljust(size, b"\x90")[:size]


def step(mod, machine, code):
    raw = bytes.fromhex(code).ljust(16, b"\x90")
    if mod is move:
        machine.image = _Image(raw)
        machine.cache = {}
        machine.step(0x1000)
    else:
        ins = mod.decode(lambda va, n: raw[:n], 0x1000)
        machine.step(ins)
    return machine


def machine(mod, value=0x8000000000000001):
    m = mod.Machine(_Image(b"\x90" * 16) if mod is move else None)
    for reg in range(16):
        m.regs[reg] = value
    m.regs[1] = 4  # rcx, for shift-by-cl
    m.cf = m.zf = m.sf = m.pf = True
    if hasattr(m, "of"):
        m.of = True
    m.af = True
    return m


MODULES = (move, split)


class ShiftUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIs(move.Machine(_Image(b"\x90" * 16)).af, False)
        self.assertIs(split.Machine(None).af, False)

    def test_shl_shr_sar_poison_af(self):
        for mod in MODULES:
            for code in ("48c1f93f",   # sar rcx, 63 (pinned, move)
                         "48c1f83f",   # sar rax, 63 (pinned, both)
                         "49c1f93f",   # sar r9, 63 (pinned, split)
                         "49c1e403",   # shl r12, 3 (pinned, split search)
                         "48c1e005",   # shl rax, 5
                         "48c1ea0b",   # shr rdx, 11
                         "48d3e0",     # shl rax, cl (cl=4)
                         "480fa4d804",  # shld rax, rbx, 4
                         "480facd804"):  # shrd rax, rbx, 4
                m = step(mod, machine(mod), code)
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_logic_ops_poison_af(self):
        for mod in MODULES:
            for code in ("4821d8",   # and rax, rbx
                         "4809d8",   # or rax, rbx
                         "4831d8",   # xor rax, rbx
                         "4831c0",   # xor rax, rax
                         "4885d8"):  # test rax, rbx
                m = step(mod, machine(mod), code)
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_zero_count_and_rotate_keep_af(self):
        for mod in MODULES:
            m = step(mod, machine(mod), "48c1e000")  # shl rax, 0
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod), "48c1c803")  # ror rax, 3
            self.assertIs(m.af, True, mod.__name__)

    def test_add_cmp_define_af_after_shift(self):
        for mod in MODULES:
            m = machine(mod, value=1)
            step(mod, m, "48c1e001")       # shl rax, 1 -> af poisoned
            self.assertIsNone(m.af, mod.__name__)
            m.regs[0] = 1
            step(mod, m, "4883c00f")       # add rax, 15: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod, value=0x10), "4883f801")  # cmp 1
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod, value=0x11), "4883f801")
            self.assertIs(m.af, False, mod.__name__)


if __name__ == "__main__":
    unittest.main()
