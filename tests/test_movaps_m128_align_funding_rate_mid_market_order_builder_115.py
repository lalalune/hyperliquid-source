#!/usr/bin/env python3
"""Aligned-SSE m128 operands in the funding-rate / mid-market-order-builder interpreters (#115).

The m128 form of MOVAPS (and of MOVAPD/MOVDQA, which the same decoder arm
accepts) requires a 16-byte aligned operand (#GP otherwise); both
interpreters decoded every 0F 10/11, 0F 28/29 and 0F 6F/7F form as one
unaligned "movx" and silently copied a misaligned m128 operand.  Other
tools in this repo (e.g. book_peer_links_115) already fault on it.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_rate115 as dispatch  # noqa: E402
import mid_market_order_builder_115 as home_path  # noqa: E402

MODULES = (dispatch, home_path)
HEAP = 0x600000000  # HEAP_BASE in both tools, 16-byte aligned
VALUE = int.from_bytes(bytes(range(16)), "little")
OTHER = int.from_bytes(bytes(range(16, 32)), "little")


class FakeImage:
    """Heap-only stand-in: no statics, no relative relocations."""

    blob = b""

    def relative(self):
        return {}

    def offset(self, va):
        raise dispatch.EvidenceError("no image")


def run(mod, code, rax=HEAP, xmm0=OTHER):
    machine = mod.Machine(FakeImage())
    machine.regs[mod.RAX] = rax
    machine.xmm[0] = xmm0
    machine.memory.put_bytes(HEAP, bytes(range(64)))
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class MovapsM128Align(unittest.TestCase):
    def test_register_form_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f28c1"))  # movaps xmm0, xmm1
            m.xmm[1] = VALUE
            m.step(mod.decode(lambda va, n: bytes.fromhex("0f28c1").ljust(16, b"\x90")[:n], 0x1000))
            self.assertEqual(m.xmm[0], VALUE)

    def test_aligned_memory_load_and_store_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f2800"))  # movaps xmm0, [rax]
            self.assertEqual(m.xmm[0], VALUE)
            m = run(mod, bytes.fromhex("660f2900"))  # movapd [rax], xmm0
            self.assertEqual(m.memory.bytes_at(HEAP, 16),
                             OTHER.to_bytes(16, "little"))

    def test_unaligned_aligned_forms_refused_both(self):
        forms = ("0f2800",    # movaps xmm0, [rax]
                 "0f2900",    # movaps [rax], xmm0
                 "660f2800",  # movapd xmm0, [rax]
                 "660f2900",  # movapd [rax], xmm0
                 "660f6f00",  # movdqa xmm0, [rax]
                 "660f7f00")  # movdqa [rax], xmm0
        for mod in MODULES:
            for code in forms:
                for off in (1, 8, 15):
                    with self.assertRaises(mod.Halt, msg=(mod.__name__, code, off)):
                        run(mod, bytes.fromhex(code), rax=HEAP + off)

    def test_unaligned_unaligned_forms_still_copy_both(self):
        for mod in MODULES:
            for code in ("0f1000",    # movups xmm0, [rax]
                         "660f1000",  # movupd xmm0, [rax]
                         "f30f6f00"):  # movdqu xmm0, [rax]
                m = run(mod, bytes.fromhex(code), rax=HEAP + 1)
                self.assertEqual(m.xmm[0],
                                 int.from_bytes(bytes(range(1, 17)), "little"))


if __name__ == "__main__":
    unittest.main()
