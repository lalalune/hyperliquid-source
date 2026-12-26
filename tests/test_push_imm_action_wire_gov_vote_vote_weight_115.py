import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_gov_vote_codec_115 as gov  # noqa: E402
import action_wire_vote_weight_writer_115 as vote  # noqa: E402

VA = 0x1000
MODULES = (gov, vote)
RAX = 0


class Image:
    def __init__(self, blob):
        self.blob = blob
        self.cache = {}

    def read(self, va, n):
        return self.blob[va - VA:va - VA + n]


def decode(mod, code):
    return mod.decode(Image(code.ljust(16, b"\x90")), VA)


def run(mod, code):
    emu = mod.Machine(Image(code + b"\xc3"), {})
    emu.zf = emu.cf = emu.sf = emu.of = True  # PUSH touches no flags
    if hasattr(emu, "pf"):
        emu.pf = True
    emu.run(VA)
    return emu


class PushImmTests(unittest.TestCase):
    def test_decode_forms(self):
        # Encodings confirmed with gcc/objdump (push $1 / push $-1 /
        # pushw $1 / pushw $-1); 68h carries imm32, 66h imm16.
        forms = (("6801000000", 8, 5, 1), ("68ffffffff", 8, 5, -1),
                 ("680080ffff", 8, 5, -32768), ("6a01", 8, 2, 1),
                 ("6aff", 8, 2, -1), ("6a80", 8, 2, -128),
                 ("66680100", 2, 4, 1), ("6668ffff", 2, 4, -1),
                 ("666a01", 2, 3, 1), ("666aff", 2, 3, -1))
        for mod in MODULES:
            for code, size, length, imm in forms:
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.size, row.length, row.imm),
                                 ("pushimm", size, length, imm))
            # Sibling PUSH/POP r64 forms still decode.
            self.assertEqual(decode(mod, bytes.fromhex("50")).op, "push")
            self.assertEqual(decode(mod, bytes.fromhex("58")).op, "pop")

    def test_execute_sign_extend(self):
        for mod in MODULES:
            # push imm; pop rax -- value sign-extended to 64 bits.
            cases = (("6801000000", 1), ("68ffffffff", 0xFFFFFFFFFFFFFFFF),
                     ("680080ffff", 0xFFFFFFFFFFFF8000),
                     ("6a7f", 0x7F), ("6a80", 0xFFFFFFFFFFFFFF80),
                     ("6aff", 0xFFFFFFFFFFFFFFFF))
            for code, want in cases:
                emu = run(mod, bytes.fromhex(code + "58"))
                self.assertEqual(emu.regs[RAX], want, code)
                self.assertTrue(emu.zf and emu.cf and emu.sf and emu.of)
            # 66h pushes a two-byte slot: pushw imm; pop ax.
            for code, want in (("66680100", 1), ("6668ffff", 0xFFFF),
                               ("666a80", 0xFF80), ("666aff", 0xFFFF)):
                emu = run(mod, bytes.fromhex(code + "6658"))
                self.assertEqual(emu.regs[RAX] & 0xFFFF, want, code)


if __name__ == "__main__":
    unittest.main()
