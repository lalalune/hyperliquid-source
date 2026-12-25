import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re21_caller_deduct115  # noqa: E402
import re21_payer_schedule115  # noqa: E402
import re21_storage_opcodes_b115  # noqa: E402
import re21_transfer_balance115  # noqa: E402
import risk_outcome_set_115  # noqa: E402

TOOLS = (re21_caller_deduct115, re21_payer_schedule115, re21_storage_opcodes_b115, re21_transfer_balance115, risk_outcome_set_115,)
VA = 0x1000


class Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return self._code[va - VA:va - VA + size].ljust(size, b"\x90")


def machine(tool, raw):
    return tool.Machine(Image(bytes(raw)))


class PushRm16Tests(unittest.TestCase):
    def test_push_rm16_uses_two_byte_slot(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0xFF, 0xF3])  # push bx
                m.regs[3] = 0x1122334455667788
                rsp = m.regs[4]
                m.step(VA)
                self.assertEqual(m.regs[4], rsp - 2)
                self.assertEqual(m.load(m.regs[4], 2), 0x7788)

    def test_push_word_at_rsp_reads_before_decrement(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0xFF, 0x34, 0x24])  # push word [rsp]
                rsp = m.regs[4]
                m.store(rsp, 2, 0xABCD)
                m.step(VA)
                self.assertEqual(m.regs[4], rsp - 2)
                self.assertEqual(m.load(m.regs[4], 2), 0xABCD)

    def test_pop_r16_preserves_upper_bits(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, [0x66, 0x5B])  # pop bx
                rsp = m.regs[4]
                m.store(rsp, 2, 0x0099)
                m.regs[3] = 0x1122334455667788
                m.step(VA)
                self.assertEqual(m.regs[4], rsp + 2)
                self.assertEqual(m.regs[3], 0x1122334455660099)

    def test_push_rm64_controls_unchanged(self):
        for tool in TOOLS:
            for raw in ([0xFF, 0xF3], [0x48, 0xFF, 0xF3], [0x66, 0x48, 0xFF, 0xF3]):
                with self.subTest(tool=tool.__name__, raw=bytes(raw).hex()):
                    m = machine(tool, raw)  # push rbx (REX.W wins over 66h)
                    m.regs[3] = 0x1122334455667788
                    rsp = m.regs[4]
                    m.step(VA)
                    self.assertEqual(m.regs[4], rsp - 8)
                    self.assertEqual(m.load(m.regs[4], 8), 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
