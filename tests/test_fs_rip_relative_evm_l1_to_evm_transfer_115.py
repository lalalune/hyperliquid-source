import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_l1_to_evm_transfer_115 as target  # noqa: E402


BASE = 0x1000
DATA = 0x2000_0000


class FakeImage:
    relative = {}

    def __init__(self, code):
        self.raw = bytes(code) + b"\x90" * 32

    def code(self, va, size):
        return self.raw[va - BASE:va - BASE + size]


def machine(code):
    return target.Machine(FakeImage(code))

class FsRipRelativeTests(unittest.TestCase):
    def make(self, code):
        m = machine(code)
        m.add_region(BASE, 0x40, bytes(range(0x40)))
        return m

    def test_fs_override_on_rip_relative_operand_is_refused(self):
        m = self.make(b"\x64\x48\x8b\x05\x10\x00\x00\x00")  # mov rax, fs:[rip+0x10]
        with self.assertRaises(target.ToolError):
            m.step(BASE)
        self.assertEqual(m.regs[0], 0)

    def test_plain_rip_relative_operand_still_loads(self):
        m = self.make(b"\x48\x8b\x05\x10\x00\x00\x00")  # mov rax, [rip+0x10]
        m.step(BASE)
        self.assertEqual(m.regs[0], int.from_bytes(bytes(range(0x17, 0x1f)), "little"))


if __name__ == "__main__":
    unittest.main()
