#!/usr/bin/env python3
"""Undefined AF after shifts in vault-base-conversion / vault-withdraw-gate (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
vault_base_conversion115 body 0x3beb980 has 48c1ea0b (shr rdx, 11)
at 0x3bebb63, 48c1e005 (shl rax, 5) at 0x3bebb80 and 48c1f83f
(sar rax, 63) at 0x3bebc43, per-entry body 0x448b800 has 48c1e820
(shr rax, 32) at 0x448b84f; vault_withdraw_gate_115 gate 0x44ab4a0
has 49c1f93f (sar r9, 63) at 0x44ab731, 48c1ea1a (shr rdx, 26) at
0x44ab92d and 48c1ee3f (shr rsi, 63) at 0x44ab9a3, deque search
0x45578e0 has 49c1e403 (shl r12, 3) at 0x4557978.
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
import vault_base_conversion115 as base  # noqa: E402
import vault_withdraw_gate_115 as gate  # noqa: E402

MODULES = (base, gate)


def step(mod, machine, code):
    raw = bytes.fromhex(code).ljust(16, b"\x90")
    ins = mod.decode(lambda va, n: raw[:n], 0x1000)
    machine.step(ins)
    return machine


def machine(mod, value=0x8000000000000001):
    m = mod.Machine(None)
    for reg in range(16):
        m.regs[reg] = value
    m.regs[mod.RCX] = 4
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.af = True
    return m


class ShiftUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_shl_shr_sar_poison_af(self):
        for mod in MODULES:
            for code in ("48c1ea0b",   # shr rdx, 11 (pinned, base)
                         "48c1e005",   # shl rax, 5 (pinned, base)
                         "48c1f83f",   # sar rax, 63 (pinned, base)
                         "48c1e820",   # shr rax, 32 (pinned, base)
                         "49c1f93f",   # sar r9, 63 (pinned, gate)
                         "48c1ea1a",   # shr rdx, 26 (pinned, gate)
                         "48c1ee3f",   # shr rsi, 63 (pinned, gate)
                         "49c1e403",   # shl r12, 3 (pinned, gate)
                         "48d3e0",     # shl rax, cl (cl=4)
                         "480fa4d804", # shld rax, rbx, 4
                         "480facd804"):  # shrd rax, rbx, 4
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
            m.regs[mod.RAX] = 1
            step(mod, m, "4883c00f")       # add rax, 15: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod, value=0x10), "4883f801")  # cmp 1
            self.assertIs(m.af, True, mod.__name__)
            m = step(mod, machine(mod, value=0x11), "4883f801")
            self.assertIs(m.af, False, mod.__name__)

    def test_logic_ops_poison_af(self):
        # AF is undefined after AND/OR/XOR/TEST (Intel SDM); the
        # and/or/xor/test branch must not keep the previous AF.
        for mod in MODULES:
            for code in ("4821d8",   # and rax, rbx
                         "4809d8",   # or rax, rbx
                         "4831d8",   # xor rax, rbx
                         "4831c0",   # xor rax, rax
                         "4885c0"):  # test rax, rax
                m = step(mod, machine(mod), code)
                self.assertIsNone(m.af, (mod.__name__, code))


if __name__ == "__main__":
    unittest.main()
