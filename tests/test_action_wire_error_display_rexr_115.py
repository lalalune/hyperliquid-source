import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_error_display_115 as mod  # noqa: E402


class _Img:
    def __init__(self, code):
        self.buf = bytes(code)

    def byte(self, va):
        return self.buf[va - 0x1000]

    def read(self, va, n):
        return self.buf[va - 0x1000:va - 0x1000 + n]


class TestActionWireErrorDisplayRexR(unittest.TestCase):
    def test_group1_and_group5_ignore_rex_r(self):
        # 4C 83 C0 08 -> add rax, 8 with REX.W|REX.R (opcode ext /0 ignores REX.R)
        d1 = mod.decode(_Img(b"\x4c\x83\xc0\x08"), 0x1000)
        self.assertEqual(d1["op"], "add_i")
        self.assertEqual(d1["imm"], 8)
        # 4C 83 E8 10 -> sub rax, 16 with REX.W|REX.R (opcode ext /5)
        d2 = mod.decode(_Img(b"\x4c\x83\xe8\x10"), 0x1000)
        self.assertEqual(d2["op"], "sub_i")
        self.assertEqual(d2["imm"], 16)
        # 44 FF E0 -> jmp rax with REX.R (opcode ext /4)
        d3 = mod.decode(_Img(b"\x44\xff\xe0"), 0x1000)
        self.assertEqual(d3["op"], "jmp_rm")
        # 44 FF D0 -> call rax with REX.R (opcode ext /2)
        d4 = mod.decode(_Img(b"\x44\xff\xd0"), 0x1000)
        self.assertEqual(d4["op"], "call_rm")


if __name__ == "__main__":
    unittest.main()
