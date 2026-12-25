import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115 as book  # noqa: E402
import const_name_flow_115 as const  # noqa: E402

BASE = 0x1000


def decode(module, code):
    window = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: window[:n], BASE)


class SetccRegFieldTests(unittest.TestCase):
    def test_setcc_reg_zero_decodes_in_both(self):
        for module in (book, const):
            ins = decode(module, b"\x0f\x95\xc0")  # setne al
            self.assertEqual((ins.op, ins.a, ins.width, ins.cc, ins.size),
                             ("set", ("r", 0), 1, 5, 3))
            ins = decode(module, b"\x41\x0f\x92\xc0")  # setb r8b (REX.B extends r/m)
            self.assertEqual((ins.op, ins.a, ins.cc), ("set", ("r", 8), 2))
            # REX.R does not extend the /0 opcode extension: still setne al.
            ins = decode(module, b"\x44\x0f\x95\xc0")
            self.assertEqual((ins.op, ins.a, ins.cc), ("set", ("r", 0), 5))
            ins = decode(module, b"\x0f\x95\x40\x00")  # setne byte [rax]
            self.assertEqual((ins.op, ins.a[0], ins.size), ("set", "m", 4))

    def test_setcc_nonzero_reg_field_is_rejected_in_both(self):
        # SETcc is 0F 90-9F /0; every non-zero reg field is reserved.
        for module in (book, const):
            for code in (b"\x0f\x95\xc8", b"\x0f\x92\xd0", b"\x0f\x96\xf8",
                         b"\x0f\x97\xe9", b"\x0f\x95\x48\x00"):
                with self.assertRaises(module.EvidenceError, msg=code.hex()):
                    decode(module, code)


class MovzxHighByteTests(unittest.TestCase):
    def test_const_movzx_high_byte_source_is_refused(self):
        # 0f b6 c4 = movzx eax, ah and 0f b6 cf = movzx ecx, bh: without a
        # REX prefix codes 4-7 are the high bytes, not SPL/BPL/SIL/DIL.
        for code in (b"\x0f\xb6\xc4", b"\x0f\xb6\xcc", b"\x0f\xb6\xd4", b"\x0f\xb6\xcf"):
            with self.assertRaises(const.EvidenceError, msg=code.hex()):
                decode(const, code)
            with self.assertRaises(book.EvidenceError, msg=code.hex()):
                decode(book, code)

    def test_movzx_low_byte_sources_still_decode(self):
        ins = decode(const, b"\x0f\xb6\xc0")  # movzx eax, al
        self.assertEqual((ins.op, ins.a, ins.b, ins.cc), ("movzx", ("r", 0), ("r", 0), 1))
        ins = decode(const, b"\x40\x0f\xb6\xc4")  # movzx eax, spl (REX present)
        self.assertEqual((ins.op, ins.a, ins.b, ins.cc), ("movzx", ("r", 0), ("r", 4), 1))
        ins = decode(const, b"\x41\x0f\xb6\xc0")  # movzx eax, r8b
        self.assertEqual((ins.op, ins.a, ins.b, ins.cc), ("movzx", ("r", 0), ("r", 8), 1))
        ins = decode(const, b"\x0f\xb7\xc4")  # movzx eax, sp (word source, no high byte)
        self.assertEqual((ins.op, ins.a, ins.b, ins.cc), ("movzx", ("r", 0), ("r", 4), 2))


if __name__ == "__main__":
    unittest.main()
