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


# vfixupimmps xmm1, xmm2, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0x6D, 0x08, 0x54, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x08, 0x54, 0xCB, 0x10]  # xmm9, xmm10, xmm11, 0x10
MEM = [0x62, 0xF3, 0x6D, 0x08, 0x54, 0x08, 1]  # xmm1, xmm2, [rax], 1
MEM16 = [0x62, 0xF3, 0x6D, 0x08, 0x54, 0x48, 0x01, 2]  # [rax+16], 2
SIB = [0x62, 0xB3, 0x6D, 0x08, 0x54, 0x0C, 0x01, 4]  # [rcx+r8], 4
ALIAS_SRC = [0x62, 0xF3, 0x75, 0x08, 0x54, 0xCB, 0]  # xmm1, xmm1, xmm3, 0
ALIAS_TAB = [0x62, 0xF3, 0x6D, 0x08, 0x54, 0xC9, 0]  # xmm1, xmm2, xmm1, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


DEST = pack([0x40400000] * 4)  # 3.0 lanes
TAB_A = pack([0x76543210] * 4)
TAB_B = pack([0xFEDCBA98] * 4)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vfixupimmps", ("x", 1), ("x", 3), 2, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 0x10 << 4))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 1 << 4))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 4, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 4 << 4))
                # writemask, z, EVEX.b, L'L != 00, V'=0,
                # pp none/F3/F2, W=1, U=0, m-mmmm
                # 00/0F/0F38, opcode 55, dest/src2/table
                # xmm17, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x88, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x18, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x28, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x48, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x68, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x75, 0x00, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x69, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x55, 0xCB, 0],
                            [0x62, 0xE3, 0x6D, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x08, 0x54, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x54, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x54, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Native: table 0x76543210, dest 3.0 lanes;
                # QNaN class0 action0 keeps dest, +1.0
                # class3 action3, negative normal class6
                # action6, +inf class5 action5
                src = pack([0x7FC00001, 0x3F800000, 0xBFC00000, 0x7F800000])
                m = run(mod, base(0), {1: DEST, 2: src, 3: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x40400000, 0xFFC00000, 0xFF800000, 0x7F800000]))
                # imm8 has no result effect (native 0..255)
                m = run(mod, base(0xFF), {1: DEST, 2: src, 3: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x40400000, 0xFFC00000, 0xFF800000, 0x7F800000]))
                # Table 0xFEDCBA98: SNaN class1 action9,
                # zero class2 action10, positive normal
                # class7 action15, -inf class4 action12
                src = pack([0x7F800001, 0x00000000, 0x3FC00000, 0xFF800000])
                m = run(mod, base(0), {1: DEST, 2: src, 3: TAB_B})
                self.assertEqual(m.xmm[1], pack(
                    [0xBF800000, 0x3F800000, 0xFF7FFFFF, 0x42B40000]))
                # -0.0 is class2, -1.0 and -denormal are
                # class6, +denormal is class7 (table A)
                src = pack([0x80000000, 0xBF800000, 0x80000001, 0x00000001])
                m = run(mod, base(0), {1: DEST, 2: src, 3: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0xFFC00000, 0xFF800000, 0xFF800000, 0x80000000]))
                # Every action, B = -1.5 (class6), table
                # dword all nibbles = action
                want = [0x40400000, 0xBFC00000, 0xFFC00000,
                        0xFFC00000, 0xFF800000, 0x7F800000,
                        0xFF800000, 0x80000000, 0x00000000,
                        0xBF800000, 0x3F800000, 0x3F000000,
                        0x42B40000, 0x3FC90FDB, 0x7F7FFFFF,
                        0xFF7FFFFF]
                for action in range(16):
                    tab = pack([action * 0x11111111] * 4)
                    m = run(mod, base(0),
                            {1: DEST, 2: pack([0xBFC00000] * 4), 3: tab})
                    self.assertEqual(m.xmm[1], pack([want[action]] * 4), action)
                # Action1 copies an SNaN bit-exact, action2
                # ORs 0x7FC00000 into the second source
                m = run(mod, base(0), {1: DEST, 2: pack([0x7F800001] * 4),
                                       3: pack([0x11111111] * 4)})
                self.assertEqual(m.xmm[1], pack([0x7F800001] * 4))
                m = run(mod, base(0), {1: DEST, 2: pack([0x3F9E0600] * 4),
                                       3: pack([0x22222222] * 4)})
                self.assertEqual(m.xmm[1], pack([0x7FDE0600] * 4))
                src = pack([0x7FC00001, 0x3F800000, 0xBFC00000, 0x7F800000])
                m = run(mod, HIGH, {9: DEST, 10: src, 11: TAB_A})
                self.assertEqual(m.xmm[9], pack(
                    [0x40400000, 0xFFC00000, 0xFF800000, 0x7F800000]))
                m = run(mod, MEM, {1: DEST, 2: src}, {0: 0x1000},
                        {0x1000: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x40400000, 0xFFC00000, 0xFF800000, 0x7F800000]))
                m = run(mod, MEM16, {1: DEST, 2: src}, {0: 0x1000},
                        {0x1000: TAB_B, 0x1010: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x40400000, 0xFFC00000, 0xFF800000, 0x7F800000]))
                # Destination aliasing second source / table
                m = run(mod, ALIAS_SRC, {1: src, 3: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x7FC00001, 0xFFC00000, 0xFF800000, 0x7F800000]))
                m = run(mod, ALIAS_TAB, {1: TAB_A, 2: src})
                self.assertEqual(m.xmm[1], pack(
                    [0x76543210, 0xFFC00000, 0xFF800000, 0x7F800000]))


if __name__ == "__main__":
    unittest.main()
