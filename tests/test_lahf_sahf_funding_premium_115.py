import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402

TOOLS = (funding_premium115,)


def run(tool, code, regs=None, flags=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    machine.step(row)
    return machine


class LahfSahfTests(unittest.TestCase):
    def test_lahf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # lahf: SF=1 ZF=0 PF=1 CF=1 -> AH=0x87 (bit1 always 1)
                m = run(tool, "9f", {0: 0x1122334455667788},
                        {"sf": True, "zf": False, "pf": True, "cf": True})
                self.assertEqual(m.regs[0] >> 8 & 0xFF, 0x87)
                self.assertEqual(m.regs[0] & 0xFF, 0x88)

    def test_lahf_opsize_prefix_still_ah(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "669f", {0: 0}, {"sf": False, "zf": True, "pf": False, "cf": False})
                self.assertEqual(m.regs[0] >> 8 & 0xFF, 0x42)

    def test_sahf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # sahf with AH=0xC5: SF/ZF/PF/CF set, OF untouched
                m = run(tool, "9e", {0: 0xC500}, {"of": True})
                self.assertTrue(m.sf and m.zf and m.pf and m.cf)
                self.assertTrue(m.of)

    def test_sahf_clears(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "9e", {0: 0x0000},
                        {"sf": True, "zf": True, "pf": True, "cf": True})
                self.assertFalse(m.sf or m.zf or m.pf or m.cf)


if __name__ == "__main__":
    unittest.main()
