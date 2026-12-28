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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vfixupimmpd xmm1{k2}, xmm2, xmm3, imm8 (merging / zeroing)
def base(imm, z=0):
    return [0x62, 0xF3, 0xED, 0x8A if z else 0x0A, 0x54, 0xCB, imm]


HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x54, 0xCB, 0x10]  # xmm9{k7}, xmm10, xmm11, 0x10
MEM = [0x62, 0xF3, 0xED, 0x0A, 0x54, 0x08, 1]  # xmm1{k2}, xmm2, [rax], 1
MEM16 = [0x62, 0xF3, 0xED, 0x8A, 0x54, 0x48, 0x01, 2]  # {z} [rax+16], 2
SIB = [0x62, 0xB3, 0xED, 0x0B, 0x54, 0x0C, 0x01, 4]  # {k3} [rcx+r8], 4
ALIAS_SRC = [0x62, 0xF3, 0xF5, 0x0A, 0x54, 0xCB, 0]  # xmm1{k2}, xmm1, xmm3, 0
ALIAS_TAB = [0x62, 0xF3, 0xED, 0x0A, 0x54, 0xC9, 0]  # xmm1{k2}, xmm2, xmm1, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


DEST = pack([0x4008000000000000] * 2)  # 3.0 lanes
TAB_A = pack([0x76543210] * 2)
TAB_B = pack([0xFEDCBA98] * 2)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vfixupimmpd", ("x", 1), ("x", 3), 2 | 2 << 12, 7, 16))
                row = dec(mod, base(0x12, z=1))
                self.assertEqual(row.cc, 2 | 0x12 << 4 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 0x10 << 4 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 1 << 4 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 4 | 2 << 12 | 1 << 15, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 4 << 4 | 3 << 12))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=0, U=0, m-mmmm
                # 00/0F/0F38, opcode 55, dest/src2/table
                # xmm17, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x88, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x1A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x2A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x4A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x6A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xF5, 0x02, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF0, 0xED, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF2, 0xED, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xE3, 0xED, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xB3, 0xED, 0x0A, 0x54, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x54, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x54, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Native: table 0x76543210, dest 3.0 lanes;
                # QNaN class0 action0 keeps dest, -2.0
                # class6 action6 is -infinity
                src = pack([0x7FF8000000000001, 0xC000000000000000])
                m = run(mod, base(0), {1: DEST, 2: src, 3: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x4008000000000000, 0xFFF0000000000000]))
                # imm8 has no result effect (native 0 and 0xFF)
                m = run(mod, base(0xFF), {1: DEST, 2: src, 3: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x4008000000000000, 0xFFF0000000000000]))
                # +1.0 is class3 (action3 indefinite QNaN),
                # +infinity class5 action5
                src1 = pack([0x3FF0000000000000, 0x7FF0000000000000])
                m = run(mod, base(0), {1: DEST, 2: src1, 3: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0xFFF8000000000000, 0x7FF0000000000000]))
                # Table 0xFEDCBA98: SNaN class1 action9,
                # zero class2 action10; positive normal
                # class7 action15, -inf class4 action12
                m = run(mod, base(0), {1: DEST, 3: TAB_B, 2: pack(
                    [0x7FF0000000000001, 0x0000000000000000])})
                self.assertEqual(m.xmm[1], pack(
                    [0xBFF0000000000000, 0x3FF0000000000000]))
                m = run(mod, base(0), {1: DEST, 3: TAB_B, 2: pack(
                    [0x4000000000000000, 0xFFF0000000000000])})
                self.assertEqual(m.xmm[1], pack(
                    [0xFFEFFFFFFFFFFFFF, 0x4056800000000000]))
                # -0.0 is class2 (action2 keeps sign), -1.0
                # is class6; denormals follow their sign
                m = run(mod, base(0), {1: DEST, 3: TAB_A, 2: pack(
                    [0x8000000000000000, 0xBFF0000000000000])})
                self.assertEqual(m.xmm[1], pack(
                    [0xFFF8000000000000, 0xFFF0000000000000]))
                m = run(mod, base(0), {1: DEST, 3: TAB_A, 2: pack(
                    [0x8000000000000001, 0x0000000000000001])})
                self.assertEqual(m.xmm[1], pack(
                    [0xFFF0000000000000, 0x8000000000000000]))
                # Every action, second source -2.0 (class6),
                # table entry all nibbles = action (native)
                want = [0x4008000000000000, 0xC000000000000000,
                        0xFFF8000000000000, 0xFFF8000000000000,
                        0xFFF0000000000000, 0x7FF0000000000000,
                        0xFFF0000000000000, 0x8000000000000000,
                        0x0000000000000000, 0xBFF0000000000000,
                        0x3FF0000000000000, 0x3FE0000000000000,
                        0x4056800000000000, 0x3FF921FB54442D18,
                        0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF]
                for action in range(16):
                    tab = pack([action * 0x11111111] * 2)
                    m = run(mod, base(0),
                            {1: DEST, 2: pack([0xC000000000000000] * 2), 3: tab})
                    self.assertEqual(m.xmm[1], pack([want[action]] * 2), action)
                # Action1 copies an SNaN bit-exact, action2
                # quiets it preserving payload
                m = run(mod, base(0), {1: DEST, 3: pack([0x11111111] * 2),
                                       2: pack([0x7FF0000000000001] * 2)})
                self.assertEqual(m.xmm[1], pack([0x7FF0000000000001] * 2))
                m = run(mod, base(0), {1: DEST, 3: pack([0x22222222] * 2),
                                       2: pack([0x7FF0000000000001] * 2)})
                self.assertEqual(m.xmm[1], pack([0x7FF8000000000001] * 2))
                m = run(mod, HIGH, {9: DEST, 10: src, 11: TAB_A})
                self.assertEqual(m.xmm[9], pack(
                    [0x4008000000000000, 0xFFF0000000000000]))
                m = run(mod, MEM, {1: DEST, 2: src}, {0: 0x1000},
                        {0x1000: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x4008000000000000, 0xFFF0000000000000]))
                m = run(mod, MEM16, {1: DEST, 2: src}, {0: 0x1000},
                        {0x1000: TAB_B, 0x1010: TAB_A})
                self.assertEqual(m.xmm[1], pack(
                    [0x4008000000000000, 0xFFF0000000000000]))
                # Per-lane merging / zeroing (native):
                old = pack([0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB])
                m = run(mod, base(0), {1: old, 2: src, 3: TAB_A},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], pack(
                    [0xAAAAAAAAAAAAAAAA, 0xFFF0000000000000]))
                m = run(mod, base(0), {1: old, 2: src, 3: TAB_A},
                        k={2: 0x1})
                self.assertEqual(m.xmm[1], pack(
                    [0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB]))
                m = run(mod, base(0, z=1), {1: old, 2: src, 3: TAB_A},
                        k={2: 0x1})
                self.assertEqual(m.xmm[1], pack(
                    [0xAAAAAAAAAAAAAAAA, 0]))
                m = run(mod, base(0), {1: old, 2: src, 3: TAB_A},
                        k={2: 0x2})
                self.assertEqual(m.xmm[1], pack(
                    [0xAAAAAAAAAAAAAAAA, 0xFFF0000000000000]))
                m = run(mod, base(0, z=1), {1: old, 2: src, 3: TAB_A},
                        k={2: 0x2})
                self.assertEqual(m.xmm[1], pack(
                    [0, 0xFFF0000000000000]))
                m = run(mod, base(0), {1: old, 2: src, 3: TAB_A},
                        k={2: 0})
                self.assertEqual(m.xmm[1], old)
                # Mask bits above lane 1 are ignored (native)
                m = run(mod, base(0, z=1), {1: old, 2: src, 3: TAB_A},
                        k={2: 0xFC})
                self.assertEqual(m.xmm[1], 0)
                # SNaN quieted (action 2) in active lane only
                snan = pack([0x7FF0000000000001] * 2)
                tab2 = pack([0x22222222] * 2)
                m = run(mod, base(0), {1: old, 2: snan, 3: tab2},
                        k={2: 0x1})
                self.assertEqual(m.xmm[1], pack(
                    [0x7FF8000000000001, 0xBBBBBBBBBBBBBBBB]))
                m = run(mod, base(0, z=1), {1: old, 2: snan, 3: tab2},
                        k={2: 0x1})
                self.assertEqual(m.xmm[1], pack(
                    [0x7FF8000000000001, 0]))
                # Destination aliasing second source / table
                m = run(mod, ALIAS_SRC, {1: src, 3: TAB_A}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack(
                    [0x7FF8000000000001, 0xFFF0000000000000]))
                m = run(mod, ALIAS_TAB, {1: TAB_A, 2: src}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack(
                    [0x76543210, 0xFFF0000000000000]))


if __name__ == "__main__":
    unittest.main()
