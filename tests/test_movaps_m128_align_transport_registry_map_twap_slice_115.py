#!/usr/bin/env python3
"""MOVAPS m128 alignment in the transport-registry-map / twap-slice interpreters (#115).

A memory MOVAPS occurs in the named bodies of both tools
(transport_registry_map_115 entry body 0x476f260:
66 0f 7f 4c 24 60 movdqa [rsp+0x60],xmm1 at 0x476f2f3 and
0f 29 84 24 a0 00 00 00 movaps [rsp+0xa0],xmm0 at 0x476f57b;
twap_slice_115 slice body 0x5a305e0:
0f 29 84 24 b0 00 00 00 movaps [rsp+0xb0],xmm0 at 0x5a3060a).
MOVAPS/MOVAPD/MOVDQA fault (#GP) on an m128 operand that is not
16-byte aligned; both interpreters decoded every 0F 10/11/28/29/
6F/7F form as one unaligned vector move and silently performed
the access at any address.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_registry_map_115 as registry  # noqa: E402
import twap_slice_115 as twap  # noqa: E402

MODULES = (registry, twap)
VALUE = 0x112233445566778899AABBCCDDEEFF00


def run(mod, code, addr):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = addr
    machine.xmm[0] = VALUE
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class MovapsM128Align(unittest.TestCase):
    def test_unaligned_movaps_store_faults_both(self):
        for mod in MODULES:
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                run(mod, bytes.fromhex("0f2900"), mod.HEAP_BASE + 8)

    def test_unaligned_movaps_load_faults_both(self):
        for mod in MODULES:
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                run(mod, bytes.fromhex("0f2800"), mod.HEAP_BASE + 8)

    def test_unaligned_movapd_movdqa_fault_both(self):
        for mod in MODULES:
            for code in ("660f2900", "660f7f00", "660f6f00"):
                with self.assertRaises(mod.Halt, msg=mod.__name__ + code):
                    run(mod, bytes.fromhex(code), mod.HEAP_BASE + 8)

    def test_aligned_movaps_store_load_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f2900"), mod.HEAP_BASE)
            self.assertEqual(m.memory.read(mod.HEAP_BASE, 16), VALUE,
                             mod.__name__)
            m.xmm[0] = 0
            row = mod.decode(
                lambda va, n: bytes.fromhex("0f2800").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)
            self.assertEqual(m.xmm[0], VALUE, mod.__name__)

    def test_unaligned_movups_movdqu_still_work_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f1100"), mod.HEAP_BASE + 8)
            self.assertEqual(m.memory.read(mod.HEAP_BASE + 8, 16), VALUE,
                             mod.__name__)
            m = run(mod, bytes.fromhex("f30f7f00"), mod.HEAP_BASE + 8)
            self.assertEqual(m.memory.read(mod.HEAP_BASE + 8, 16), VALUE,
                             mod.__name__)

    def test_register_movaps_both(self):
        for mod in MODULES:
            m = run(mod, bytes.fromhex("0f28c8"), mod.HEAP_BASE + 8)
            self.assertEqual(m.xmm[1], VALUE, mod.__name__)


if __name__ == "__main__":
    unittest.main()
