import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_fold_scale_115  # noqa: E402

TOOLS = (oi_fold_scale_115,)

def run(tool, code, regs=None, xmm=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(row)
    return machine


class BswapPopcntCmpxchg8bTests(unittest.TestCase):
    def test_bswap_32_and_64(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fc8", {0: 0x1122334455667788})  # bswap eax
                self.assertEqual(m.regs[0], 0x88776655)
                m = run(tool, "480fc8", {0: 0x1122334455667788})  # bswap rax
                self.assertEqual(m.regs[0], 0x8877665544332211)

    def test_bswap_r16_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "660fc8", {0: 0x1234})  # undefined form

    def test_popcnt_32_and_zero(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f30fb8c8", {0: 0xF0F0, 1: 0xFF})
                self.assertEqual(m.regs[1], 8)
                self.assertFalse(m.zf)
                self.assertFalse(m.cf)
                m = run(tool, "f30fb8c8", {0: 0, 1: 0xFF})
                self.assertEqual(m.regs[1], 0)
                self.assertTrue(m.zf)

    def test_cmpxchg8b_match_and_mismatch(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # cmpxchg8b [rsi]; heap is zero, EDX:EAX = 0 matches
                m = run(tool, "0fc70e", {6: tool.HEAP_BASE, 0: 0, 2: 0,
                                         1: 0x22222222, 3: 0x11111111})
                self.assertTrue(m.zf)
                self.assertEqual(m.memory.read(tool.HEAP_BASE, 8),
                                 0x2222222211111111)
                blob = bytes.fromhex("0fc70e").ljust(16, b"\x90")
                row = tool.decode(lambda va, n: blob[:n], 0)
                m = tool.Machine(None)
                m.memory.write(tool.HEAP_BASE, 8, 0xAABBCCDD11223344)
                m.regs[6] = tool.HEAP_BASE
                m.step(row)
                self.assertFalse(m.zf)
                self.assertEqual(m.regs[2], 0xAABBCCDD)
                self.assertEqual(m.regs[0], 0x11223344)

    def test_reserved_forms_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0fb8c8", {0: 1})  # bare 0F B8, no F3
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0fc7c8", {})  # cmpxchg8b register operand
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0fc706", {6: tool.HEAP_BASE})  # /0 reserved


if __name__ == "__main__":
    unittest.main()
