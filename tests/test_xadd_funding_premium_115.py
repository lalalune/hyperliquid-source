import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402

TOOLS = (funding_premium115,)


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



class XaddTests(unittest.TestCase):
    def test_xadd32_exchanges_and_adds(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fc1c1", regs={0: 5, 1: 7})
                self.assertEqual(m.regs[1], 12)
                self.assertEqual(m.regs[0], 7)

    def test_xadd8_and_alias(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fc0c1", regs={0: 0x100 | 0xFF, 1: 0x200 | 1})
                self.assertEqual(m.regs[1] & 0xFF, 0)
                self.assertEqual(m.regs[0] & 0xFF, 1)
                self.assertTrue(m.zf)
                m = run(tool, "0fc1c0", regs={0: 21})
                self.assertEqual(m.regs[0], 42)


if __name__ == "__main__":
    unittest.main()
