import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import abci_state_save_generic_115 as generic  # noqa: E402
import abci_state_save_timed_115 as timed  # noqa: E402

TOOLS = (generic, timed)
VA = 0x1000
SP = 0x7F0000


class FakeImage:
    def __init__(self, code):
        self.data = code + bytes(16)

    def fetch(self, va):
        return generic.cpu.decode(self.data, va - VA, va)

    def read_only(self, va):
        return None


def machine(tool, code, mark=0x2000):
    m = object.__new__(tool.Machine)
    tool.cpu.Machine.__init__(m, FakeImage(code))
    m.pc = VA
    m.set_reg(tool.cpu.RSP, SP)
    if mark is not None:
        m.store(SP, 8, mark)
    return m


class RetImm16(unittest.TestCase):
    def test_pops_return_and_releases_imm16(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, b"\xc2" + struct.pack("<H", 0x28))
                m.step()
                self.assertEqual(m.pc, 0x2000)
                self.assertEqual(m.get(tool.cpu.RSP, 64), SP + 8 + 0x28)

    def test_zero_imm_matches_plain_ret(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, b"\xc2\x00\x00")
                m.step()
                self.assertEqual((m.pc, m.get(tool.cpu.RSP, 64)), (0x2000, SP + 8))

    def test_return_mark_raises_done_after_release(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, b"\xc2" + struct.pack("<H", 0x10), mark=tool.cpu.RETURN_MARK)
                with self.assertRaises(tool.cpu.Done):
                    m.step()
                self.assertEqual(m.get(tool.cpu.RSP, 64), SP + 8 + 0x10)

    def test_unknown_return_and_prefixed_forms_refused(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.cpu.ToolError):
                    machine(tool, b"\xc2\x08\x00", mark=None).step()
                with self.assertRaises(tool.cpu.ToolError):
                    machine(tool, b"\x66\xc2\x08\x00").step()
                with self.assertRaises(tool.cpu.ToolError):
                    machine(tool, b"\xf3\xc2\x08\x00").step()


if __name__ == "__main__":
    unittest.main()
