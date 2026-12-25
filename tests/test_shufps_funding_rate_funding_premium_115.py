import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import funding_rate115  # noqa: E402

TOOLS = (funding_rate115, funding_premium115,)


def lanes(values):
    result = 0
    for index, value in enumerate(values):
        result |= value << (32 * index)
    return result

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


class ShufpsTests(unittest.TestCase):
    def test_shufps_reverse_selectors(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # shufps xmm1, xmm0, 0x1b: lanes [23, 22, 11, 10]
                m = run(tool, "0fc6c81b",
                        xmm={0: lanes([10, 11, 12, 13]),
                             1: lanes([20, 21, 22, 23])})
                self.assertEqual(m.xmm[1], lanes([23, 22, 11, 10]))

    def test_shufps_identity_selectors(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # shufps xmm1, xmm0, 0xe4: lanes [20, 21, 12, 13]
                m = run(tool, "0fc6c8e4",
                        xmm={0: lanes([10, 11, 12, 13]),
                             1: lanes([20, 21, 22, 23])})
                self.assertEqual(m.xmm[1], lanes([20, 21, 12, 13]))

    def test_prefixed_forms_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "f30fc6c800")  # F3 0F C6 is not shufps


if __name__ == "__main__":
    unittest.main()
