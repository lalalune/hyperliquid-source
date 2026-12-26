import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_slab_link_115  # noqa: E402
import bridge_eth_event_wire_115  # noqa: E402

TOOLS = (bridge_eth_event_wire_115, book_slab_link_115)


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), 0x1000)


class XchgByteTests(unittest.TestCase):
    def test_xchg_byte_register_forms_decode(self):
        # 0x86 is XCHG r/m8, r8 (Intel SDM); both tools halted with
        # "undecodable opcode 0x86" even though their interpreters
        # already execute "xchg" (the 0x90+r and, in book-slab, the
        # 0x87 forms).
        cases = (
            b"\x86\xc8",        # xchg al, cl
            b"\x86\xd8",        # xchg al, bl
            b"\x41\x86\xc8",    # xchg r8b, cl (REX.B)
            b"\x44\x86\xc8",    # xchg al, r9b (REX.R)
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in cases:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, "xchg")
                    self.assertEqual(insn.width, 1)
                    self.assertEqual(insn.size, len(code))

    def test_xchg_byte_memory_forms_decode(self):
        cases = (
            b"\x86\x08",            # xchg [rax], cl
            b"\x86\x48\x08",        # xchg [rax+8], cl
            b"\x86\x0c\x24",        # xchg [rsp], cl (SIB)
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in cases:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, "xchg")
                    self.assertEqual(insn.width, 1)
                    self.assertEqual(insn.size, len(code))
                    self.assertEqual(insn.a[0], "m")

    def test_neighbouring_forms_still_decode(self):
        defined = (
            (b"\x84\xc8", "test", 1),   # test al, cl
            (b"\x88\xc8", "mov", 1),    # mov al, cl
            (b"\x8a\xc8", "mov", 1),    # mov cl, al
            (b"\x90", "nop", None),     # nop
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, op, width in defined:
                    insn = decode(tool, code)
                    self.assertEqual(insn.op, op)
                    if width is not None:
                        self.assertEqual(insn.width, width)
                    self.assertEqual(insn.size, len(code))


if __name__ == "__main__":
    unittest.main()
