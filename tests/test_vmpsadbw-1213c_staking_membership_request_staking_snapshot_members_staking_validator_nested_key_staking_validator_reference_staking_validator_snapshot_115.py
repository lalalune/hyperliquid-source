import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine



# vmpsadbw xmm1, xmm2, xmm3, imm8
def base(imm):
    return [0xC4, 0xE3, 0x69, 0x42, 0xCB, imm]


HIGH = [0xC4, 0x43, 0x29, 0x42, 0xDC, 5]  # xmm11, xmm10, xmm12, 5
ALIAS1 = [0xC4, 0xE3, 0x71, 0x42, 0xCB, 5]  # xmm1, xmm1, xmm3, 5
ALIAS2 = [0xC4, 0xE3, 0x69, 0x42, 0xC9, 5]  # xmm1, xmm2, xmm1, 5

# (src1, src2) byte sets, byte 0 first
SETS = [
    (bytes(range(16)), bytes(range(15, -1, -1))),
    (bytes([255] * 16), bytes(16)),
    (bytes(16), bytes([255] * 16)),
    (bytes([10,200,30,40,250,60,70,80,90,100,110,120,130,140,150,160]),
     bytes([200,10,220,30,40,230,60,70,80,90,240,110,120,130,140,150])),
    (bytes([128] * 16), bytes([0,255] * 8)),
    (bytes([1,2,4,8,16,32,64,128,255,254,253,252,251,250,249,248]),
     bytes([248,249,250,251,252,253,254,255,128,64,32,16,8,4,2,1])),
]

# (set index, imm8, dest), native
CASES = [
    (0, 0x00, 0x00140018001C002000240028002C0030),
    (0, 0x01, 0x0008000A000C001000140018001C0020),
    (0, 0x02, 0x000C000A000800080008000A000C0010),
    (0, 0x03, 0x001C001800140010000C000A00080008),
    (0, 0x04, 0x0008000A000C001000140018001C0020),
    (0, 0x05, 0x000C000A000800080008000A000C0010),
    (0, 0x06, 0x001C001800140010000C000A00080008),
    (0, 0x07, 0x002C002800240020001C001800140010),
    (0, 0x08, 0x00140018001C002000240028002C0030),
    (0, 0x09, 0x0008000A000C001000140018001C0020),
    (0, 0x0F, 0x002C002800240020001C001800140010),
    (0, 0x10, 0x00140018001C002000240028002C0030),
    (0, 0x20, 0x00140018001C002000240028002C0030),
    (0, 0x40, 0x00140018001C002000240028002C0030),
    (0, 0x80, 0x00140018001C002000240028002C0030),
    (0, 0xF8, 0x00140018001C002000240028002C0030),
    (0, 0xFF, 0x002C002800240020001C001800140010),
    (0, 0x2A, 0x000C000A000800080008000A000C0010),
    (1, 0x00, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x01, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x02, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x03, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x04, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x05, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x06, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x07, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x08, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x09, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x0F, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x10, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x20, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x40, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x80, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0xF8, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0xFF, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (1, 0x2A, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x00, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x01, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x02, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x03, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x04, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x05, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x06, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x07, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x08, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x09, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x0F, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x10, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x20, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x40, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x80, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0xF8, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0xFF, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (2, 0x2A, 0x03FC03FC03FC03FC03FC03FC03FC03FC),
    (3, 0x00, 0x019001900190012C0258010401A40244),
    (3, 0x01, 0x010400F000DC01900014019002300078),
    (3, 0x02, 0x008C00B400DC019001A400A0020801CC),
    (3, 0x03, 0x00A000C800F001540168017C017C0190),
    (3, 0x04, 0x0190019001900190019001900190012C),
    (3, 0x05, 0x01540140012C0118010400F000DC0190),
    (3, 0x06, 0x00DC00C800B400A0008C00B400DC0190),
    (3, 0x07, 0x000000280050007800A000C800F00154),
    (3, 0x08, 0x019001900190012C0258010401A40244),
    (3, 0x09, 0x010400F000DC01900014019002300078),
    (3, 0x0F, 0x000000280050007800A000C800F00154),
    (3, 0x10, 0x019001900190012C0258010401A40244),
    (3, 0x20, 0x019001900190012C0258010401A40244),
    (3, 0x40, 0x019001900190012C0258010401A40244),
    (3, 0x80, 0x019001900190012C0258010401A40244),
    (3, 0xF8, 0x019001900190012C0258010401A40244),
    (3, 0xFF, 0x000000280050007800A000C800F00154),
    (3, 0x2A, 0x008C00B400DC019001A400A0020801CC),
    (4, 0x00, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x01, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x02, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x03, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x04, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x05, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x06, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x07, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x08, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x09, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x0F, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x10, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x20, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x40, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x80, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0xF8, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0xFF, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (4, 0x2A, 0x01FE01FE01FE01FE01FE01FE01FE01FE),
    (5, 0x00, 0x00840139020F02F6036E03AA03C803D7),
    (5, 0x01, 0x0080013B02170306037E03BA03D803E7),
    (5, 0x02, 0x028A024D01AF012000D800D400D200E1),
    (5, 0x03, 0x036B02AE01D000E100690035001B0012),
    (5, 0x04, 0x0008000A000C001000840139020F02F6),
    (5, 0x05, 0x000C000A000800080080013B02170306),
    (5, 0x06, 0x02FA02FE03020306028A024D01AF0120),
    (5, 0x07, 0x03DB03DF03E303E7036B02AE01D000E1),
    (5, 0x08, 0x00840139020F02F6036E03AA03C803D7),
    (5, 0x09, 0x0080013B02170306037E03BA03D803E7),
    (5, 0x0F, 0x03DB03DF03E303E7036B02AE01D000E1),
    (5, 0x10, 0x00840139020F02F6036E03AA03C803D7),
    (5, 0x20, 0x00840139020F02F6036E03AA03C803D7),
    (5, 0x40, 0x00840139020F02F6036E03AA03C803D7),
    (5, 0x80, 0x00840139020F02F6036E03AA03C803D7),
    (5, 0xF8, 0x00840139020F02F6036E03AA03C803D7),
    (5, 0xFF, 0x03DB03DF03E303E7036B02AE01D000E1),
    (5, 0x2A, 0x028A024D01AF012000D800D400D200E1),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmpsadbw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, base(0xFF))
                self.assertEqual(row.cc, 2 | (0xFF << 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 10 | (5 << 4)))
                # VEX.W=1 and VEX.X=0 are ignored
                # for this register form natively
                for raw in ([0xC4, 0xE3, 0xE9, 0x42, 0xCB, 0],
                            [0xC4, 0xA3, 0x69, 0x42, 0xCB, 0]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     ("vmpsadbw", ("x", 1), ("x", 3), 2))
                # L=1 ymm, pp none/F3/F2, m-mmmm
                # 0F/0F38/00, opcode 41/43, memory
                # src2, legacy mpsadbw, EVEX form,
                # 2-byte VEX, legacy prefix/REX
                for raw in ([0xC4, 0xE3, 0x6D, 0x42, 0xCB, 0],
                            [0xC4, 0xE3, 0x68, 0x42, 0xCB, 0],
                            [0xC4, 0xE3, 0x6A, 0x42, 0xCB, 0],
                            [0xC4, 0xE3, 0x6B, 0x42, 0xCB, 0],
                            [0xC4, 0xE1, 0x69, 0x42, 0xCB, 0],
                            [0xC4, 0xE2, 0x69, 0x42, 0xCB, 0],
                            [0xC4, 0xE0, 0x69, 0x42, 0xCB, 0],
                            [0xC4, 0xE3, 0x69, 0x41, 0xCB, 0],
                            [0xC4, 0xE3, 0x69, 0x43, 0xCB, 0],
                            [0xC4, 0xE3, 0x69, 0x42, 0x09, 0],
                            [0x66, 0x0F, 0x3A, 0x42, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x08, 0x42, 0xCB, 0],
                            [0xC5, 0x69, 0x42, 0xCB, 0],
                            [0x66, 0xC4, 0xE3, 0x69, 0x42, 0xCB, 0],
                            [0x48, 0xC4, 0xE3, 0x69, 0x42, 0xCB, 0],
                            [0xF3, 0xC4, 0xE3, 0x69, 0x42, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for si, imm, want in CASES:
                    a, b = SETS[si]
                    m = run(mod, base(imm),
                            {2: int.from_bytes(a, "little"),
                             3: int.from_bytes(b, "little"),
                             1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], want, (si, hex(imm)))
                a, b = SETS[3]
                want5 = [w for s, i, w in CASES if s == 3 and i == 5][0]
                m = run(mod, HIGH,
                        {10: int.from_bytes(a, "little"),
                         12: int.from_bytes(b, "little")})
                self.assertEqual(m.xmm[11], want5)
                # dest aliasing src1 / src2: sources
                # read before dest written
                m = run(mod, ALIAS1,
                        {1: int.from_bytes(a, "little"),
                         3: int.from_bytes(b, "little")})
                self.assertEqual(m.xmm[1], want5)
                m = run(mod, ALIAS2,
                        {2: int.from_bytes(a, "little"),
                         1: int.from_bytes(b, "little")})
                self.assertEqual(m.xmm[1], want5)


if __name__ == "__main__":
    unittest.main()
