import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115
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
    def test_xadd_register_form(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # xadd eax, ecx: eax <- eax+ecx, ecx <- old eax
                m = run(tool, "0fc1c8", regs={0: 10, 1: 3})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 13)
                self.assertEqual(m.regs[1] & 0xFFFFFFFF, 10)


if __name__ == "__main__":
    unittest.main()
