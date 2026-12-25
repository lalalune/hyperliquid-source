import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import gas_auction_price  # noqa: E402
import funding_premium115  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115,)


def run(tool, code, regs=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(row)
    return machine


class XchgRegMemTests(unittest.TestCase):
    def test_xchg_eax_ecx_87(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "87c8", {0: 0x11111111, 1: 0x22222222})
                self.assertEqual((m.regs[0], m.regs[1]), (0x22222222, 0x11111111))

    def test_xchg_al_cl_86_byte(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "86c8", {0: 0x1234, 1: 0x5678})
                self.assertEqual((m.regs[0], m.regs[1]), (0x1278, 0x5634))

    def test_xchg_rax_rcx_rex_w(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "4887c8", {0: 0x1122334455667788, 1: 0x99AABBCCDDEEFF00})
                self.assertEqual((m.regs[0], m.regs[1]), (0x99AABBCCDDEEFF00, 0x1122334455667788))

    def test_xchg_memory_ecx(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "8708", {0: tool.HEAP_BASE, 1: 0xAABBCCDD})  # xchg [rax], ecx
                self.assertEqual(m.regs[1], 0)
                self.assertEqual(m.memory.read(tool.HEAP_BASE, 4), 0xAABBCCDD)

    def test_xchg_eax_r8d_rex_r(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "4487c0", {0: 0x11111111, 8: 0x22222222})  # xchg eax, r8d
                self.assertEqual((m.regs[0], m.regs[8]), (0x22222222, 0x11111111))


if __name__ == "__main__":
    unittest.main()
