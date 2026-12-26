import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_decode_115 as dec  # noqa: E402
import transport_hpack_encode_115 as enc  # noqa: E402

VA = 0x1000
MODULES = (dec, enc)
RAX, RCX, RDX, RBX = 0, 1, 2, 3


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, regs, mem):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    for reg, value in regs.items():
        emu.regs[reg] = value
    emu.memory = Memory()
    for addr, value in mem.items():
        emu.memory.write(addr, 8, value)
    emu.cf = emu.sf = emu.of = emu.pf = True
    emu.zf = False
    emu.step(row)
    return emu, row


class Cmpxchg8b16bTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("0fc70a"))  # cmpxchg8b [rdx]
            self.assertEqual((row.op, row.width, row.size),
                             ("cmpxchg8b", 8, 3))
            row = decode(mod, bytes.fromhex("480fc70a"))  # cmpxchg16b [rdx]
            self.assertEqual((row.op, row.width, row.size),
                             ("cmpxchg16b", 16, 4))
            row = decode(mod, bytes.fromhex("f00fc70a"))  # lock cmpxchg8b
            self.assertEqual((row.op, row.size), ("cmpxchg8b", 4))
            # 66/F2/F3, REX.R, register operand and /0 stay rejected
            for code in ("660fc70a", "f20fc70a", "f30fc70a", "440fc70a",
                         "0fc7ca", "0fc702"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling cmpxchg still decodes
            self.assertEqual(decode(mod, bytes.fromhex("0fb1c8")).op,
                             "cmpxchg")

    def test_cmpxchg8b_match_and_mismatch(self):
        for mod in MODULES:
            # EDX:EAX == m64 -> ECX:EBX stored, ZF=1, upper halves of
            # the source registers do not leak into the store
            emu, _ = run(mod, bytes.fromhex("0fc70a"),
                         {RDX: 0x2000, RAX: 0xAAAAAAAA11111111,
                          RBX: 0xBBBBBBBB22222222, RCX: 0xCCCCCCCC33333333},
                         {0x2000: 0x0000000011111111})
            # RDX is the address here, so EDX=0x2000 is the high half
            self.assertFalse(emu.zf)
            self.assertEqual(emu.regs[RAX], 0x11111111)
            self.assertEqual(emu.regs[RDX], 0)
            self.assertEqual(emu.memory.read(0x2000, 8), 0x11111111)
            # match: point RDX at 0x2000_00000000-free cell via [rax]
            emu, _ = run(mod, bytes.fromhex("0fc708"),  # cmpxchg8b [rax]
                         {RAX: 0x2000, RDX: 0xAAAAAAAA00000000,
                          RBX: 0xBBBBBBBB22222222, RCX: 0xCCCCCCCC33333333},
                         {0x2000: 0x0000000000002000})
            self.assertTrue(emu.zf)
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0x3333333322222222)
            self.assertTrue(emu.cf and emu.sf and emu.of and emu.pf)

    def test_cmpxchg16b_match_and_mismatch(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("480fc708"),  # [rax]
                         {RAX: 0x2000, RDX: 0x4444444444444444,
                          RBX: 0x5555555555555555, RCX: 0x6666666666666666},
                         {0x2000: 0x2000, 0x2008: 0x4444444444444444})
            self.assertTrue(emu.zf)
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0x5555555555555555)
            self.assertEqual(emu.memory.read(0x2008, 8),
                             0x6666666666666666)
            emu, _ = run(mod, bytes.fromhex("480fc708"),
                         {RAX: 0x2000, RDX: 0x4444444444444444,
                          RBX: 0x5555555555555555, RCX: 0x6666666666666666},
                         {0x2000: 0x7777777777777777,
                          0x2008: 0x8888888888888888})
            self.assertFalse(emu.zf)
            self.assertEqual(emu.regs[RAX], 0x7777777777777777)
            self.assertEqual(emu.regs[RDX], 0x8888888888888888)
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0x7777777777777777)
            self.assertTrue(emu.cf and emu.sf and emu.of and emu.pf)


if __name__ == "__main__":
    unittest.main()
