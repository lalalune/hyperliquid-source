"""MOV r16, imm16 (66 B8+rw) must consume exactly two immediate bytes (#115).

Intel SDM MOV: B8+rw iw with a 66 prefix, B8+rd id without, and
REX.W + B8+rd io (imm64). Both evaluators read an imm32 for the
16-bit form, so the decoded instruction was two bytes too long and
the following bytes were swallowed into the immediate.
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
_stub = types.ModuleType("elf_index")
_stub.sections = lambda blob: []
sys.modules.setdefault("elf_index", _stub)

import transport_lz4_stream_api_115 as lz4  # noqa: E402
import transport_peer_count_115 as peer  # noqa: E402

VA = 0x1000
# mov ax, 0x1234 ; then bytes that must remain the next instruction
CODE16 = bytes.fromhex("66b83412") + bytes.fromhex("b878563412")
CODE32 = bytes.fromhex("b878563412")
CODE64 = bytes.fromhex("48b8" + "8877665544332211")


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.patches = {}
        self.cache = {}

    def byte(self, va):
        return self.code[va - VA]

    def window(self, va, n):
        return self.code[va - VA:va - VA + n]


class MovImm16Test(unittest.TestCase):
    def test_peer_count(self):
        ins = peer.decode(CODE16, VA, VA)
        self.assertEqual((ins.op, ins.width, ins.size), ("mov", 2, 4))
        self.assertEqual(ins.b, ("i", 0x1234))
        self.assertEqual(ins.next, VA + 4)
        m = peer.Machine(None, [])
        m.fresh()
        m.regs[0] = 0xDEADBEEF00000000
        m.step(ins)
        self.assertEqual(m.regs[0], 0xDEADBEEF00001234)
        ins32 = peer.decode(CODE32, VA, VA)
        self.assertEqual((ins32.width, ins32.size, ins32.b), (4, 5, ("i", 0x12345678)))
        ins64 = peer.decode(CODE64, VA, VA)
        self.assertEqual((ins64.width, ins64.size, ins64.b),
                         (8, 10, ("i", 0x1122334455667788)))

    def test_lz4_stream_api(self):
        ins = lz4.decode(FakeImage(CODE16), VA)
        self.assertEqual((ins.op, ins.bits, ins.size), ("mov", 16, 4))
        self.assertEqual(ins.imm, 0x1234)
        m = lz4.Machine(FakeImage(CODE16), VA, VA + len(CODE16))
        m.regs[0] = 0xDEADBEEF00000000
        self.assertEqual(m.step(ins), VA + 4)
        self.assertEqual(m.regs[0], 0xDEADBEEF00001234)
        ins32 = lz4.decode(FakeImage(CODE32), VA)
        self.assertEqual((ins32.bits, ins32.size, ins32.imm), (32, 5, 0x12345678))
        ins64 = lz4.decode(FakeImage(CODE64), VA)
        self.assertEqual((ins64.bits, ins64.size, ins64.imm),
                         (64, 10, 0x1122334455667788))


if __name__ == "__main__":
    unittest.main()
