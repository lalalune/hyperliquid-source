#!/usr/bin/env python3
"""Aligned-SSE m128 operands in the OI cap/price-gate interpreters (#115).

MOVAPS occurs in the named bodies of both tools (oi_cap_predicate_115 at-cap test body 0x44883f0: 0f 29 54 24 20 movaps at 0x4488d8f; oi_price_gate_115 price gate body 0x447ab80: 0f 29 84 24 90 01 00 00 movaps at 0x447b1a0). The m128 form of MOVAPS/MOVAPD (0F/66 0F 28/29) and MOVDQA
(66 0F 6F/7F) requires a 16-byte aligned operand (#GP otherwise); both
interpreters decoded every 0F 10/11, 0F 28/29 and 0F 6F/7F form as one
unaligned "movx" and silently copied a misaligned m128 operand.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import oi_cap_predicate_115 as oi_cap  # noqa: E402
import oi_price_gate_115 as oi_price  # noqa: E402

MODULES = (oi_cap, oi_price)
HEAP = 0x600000000
VALUE = int.from_bytes(bytes(range(16)), "little")
OTHER = int.from_bytes(bytes(range(16, 32)), "little")


def run(mod, code, rax=HEAP, xmm0=OTHER):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.xmm[0] = xmm0
    machine.memory.put_bytes(HEAP, bytes(range(64)))
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class MovapsMovdqaM128Align(unittest.TestCase):
    def test_register_form_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f28c1"))
            m.xmm[1] = VALUE
            m.step(mod.decode(
                lambda va, n: bytes.fromhex("0f28c1").ljust(16, b"\x90")[:n],
                0x1000))
            self.assertEqual(m.xmm[0], VALUE)

    def test_aligned_memory_load_and_store_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f2800"))
            self.assertEqual(m.xmm[0], VALUE)
            m = run(mod, bytes.fromhex("660f7f00"))
            self.assertEqual(m.memory.bytes_at(HEAP, 16),
                             OTHER.to_bytes(16, "little"))

    def test_unaligned_aligned_forms_refused_both(self):
        forms = ("0f2800", "0f2900", "660f2800",
                 "660f2900", "660f6f00", "660f7f00")
        for mod in MODULES:
            for code in forms:
                for off in (1, 8, 15):
                    with self.assertRaises(mod.Halt,
                                           msg=(mod.__name__, code, off)):
                        run(mod, bytes.fromhex(code), rax=HEAP + off)

    def test_unaligned_unaligned_forms_still_copy_both(self):
        for mod in MODULES:
            for code in ("0f1000", "660f1000", "f30f6f00"):
                m = run(mod, bytes.fromhex(code), rax=HEAP + 1)
                self.assertEqual(m.xmm[0],
                                 int.from_bytes(bytes(range(1, 17)), "little"))


if __name__ == "__main__":
    unittest.main()
