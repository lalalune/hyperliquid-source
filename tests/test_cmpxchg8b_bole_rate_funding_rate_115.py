import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import funding_rate115  # noqa: E402

TOOLS = (bole_rate115, funding_rate115,)


def run(tool, code, regs=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(row)
    return machine


class Cmpxchg8bTests(unittest.TestCase):
    def test_match_stores_ecx_ebx(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # cmpxchg8b [rsi]; heap is zero, EDX:EAX = 0 matches
                m = run(tool, "0fc70e", {6: tool.HEAP_BASE, 0: 0, 2: 0,
                                         1: 0x22222222, 3: 0x11111111})
                self.assertTrue(m.zf)
                self.assertEqual(m.memory.read(tool.HEAP_BASE, 8), 0x2222222211111111)

    def test_mismatch_loads_edx_eax(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                blob = bytes.fromhex("0fc70e").ljust(16, b"\x90")
                row = tool.decode(lambda va, n: blob[:n], 0)
                m = tool.Machine(None)
                m.memory.write(tool.HEAP_BASE, 8, 0xAABBCCDD11223344)
                m.regs[6] = tool.HEAP_BASE
                m.step(row)
                self.assertFalse(m.zf)
                self.assertEqual(m.regs[2], 0xAABBCCDD)
                self.assertEqual(m.regs[0], 0x11223344)

    def test_register_and_reserved_forms_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0fc7c8", {})  # /1 but register operand
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0fc706", {6: tool.HEAP_BASE})  # /0 reserved


if __name__ == "__main__":
    unittest.main()
