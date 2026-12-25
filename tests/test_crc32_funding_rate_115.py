import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_rate115  # noqa: E402

TOOLS = (funding_rate115,)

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


class Crc32Tests(unittest.TestCase):
    def test_crc32_32(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # crc32 ecx, eax
                m = run(tool, "f20f38f1c8", {0: 0x12345678, 1: 0})
                self.assertEqual(m.regs[1], 0xFA745634)

    def test_crc32_byte(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # crc32 ecx, al
                m = run(tool, "f20f38f0c8", {0: 0x41, 1: 0xFFFFFFFF})
                self.assertEqual(m.regs[1], 0x1E923211)

    def test_crc32_64_zero_extends(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # crc32 rcx, rax
                m = run(tool, "f2480f38f1c8",
                        {0: 0x0102030405060708, 1: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[1], 0xAAD1B096)

    def test_bare_and_66_byte_forms_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0f38f1c8", {0: 1})  # no F2: not crc32
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "66f20f38f0c8", {0: 1})  # 66 byte form


if __name__ == "__main__":
    unittest.main()
