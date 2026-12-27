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
    machine.k = [0] * 8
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


# vpcmpud k1, xmm2, xmm3, 6 / vpcmpuq k1, xmm2, xmm3, 0
CASES = {"vpcmpud": [0x62, 0xF3, 0x6D, 0x08, 0x1E, 0xCB, 0x06],
         "vpcmpuq": [0x62, 0xF3, 0xED, 0x08, 0x1E, 0xCB, 0x00]}
HIGH = {"vpcmpud": [0x62, 0xD3, 0x2D, 0x08, 0x1E, 0xF9, 0x01],
        "vpcmpuq": [0x62, 0xD3, 0xAD, 0x08, 0x1E, 0xF9, 0x01]}
MEM = {"vpcmpud": [0x62, 0xF3, 0x6D, 0x08, 0x1E, 0x49, 0x01, 0x02],
       "vpcmpuq": [0x62, 0xF3, 0xED, 0x08, 0x1E, 0x49, 0x01, 0x02]}
SIB = [0x62, 0xD3, 0x6D, 0x08, 0x1E, 0x4C, 0x80, 0x01, 0x05]
CC = {"vpcmpud": 2 | 6 << 4, "vpcmpuq": 2}

# Native vectors, unsigned compares.
# d src1 [-5,0,7,-2**31] vs src2 [-5,-1,7,2**31-1];
# q src1 [-5,-2**63] vs src2 [-5,2**63-1].
D1 = sum((v & 0xFFFFFFFF) << (32 * i)
         for i, v in enumerate([-5, 0, 7, -(2 ** 31)]))
D2 = sum((v & 0xFFFFFFFF) << (32 * i)
         for i, v in enumerate([-5, -1, 7, 2 ** 31 - 1]))
Q1 = sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
         for i, v in enumerate([-5, -(2 ** 63)]))
Q2 = sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
         for i, v in enumerate([-5, 2 ** 63 - 1]))
SRC = {"vpcmpud": (D1, D2), "vpcmpuq": (Q1, Q2)}
# Predicates 0..7 = EQ LT LE FALSE NE NLT NLE TRUE.
EXPECT = {"vpcmpud": [5, 2, 7, 0, 10, 13, 8, 15],
          "vpcmpuq": [1, 0, 1, 0, 2, 3, 2, 3]}
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b,
                                      row.size, row.cc),
                                     (name, ("k", 1), ("x", 3), 7,
                                      CC[name]))
                    row = dec(mod, HIGH[name])
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 7), ("x", 9), 10 | 1 << 4))
                    row = dec(mod, MEM[name])
                    self.assertEqual((row.b, row.size, row.cc),
                                     (("m", 1, None, 1, 16, False), 8,
                                      2 | 2 << 4))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.size, row.cc),
                                 (("m", 8, 0, 4, 16, False), 9,
                                  2 | 5 << 4))
                # L'L=01/10 (ymm/zmm), aaa=1/2 (masked),
                # z, z+aaa, EVEX.b register, EVEX.b
                # memory (broadcast), pp none/F3/F2,
                # m-mmmm 0F/0F38, V'=0, X=0 register,
                # R=0, R'=0, opcode 1F (vpcmpd),
                # legacy/REX prefix before EVEX, VEX.
                for raw in ([0x62, 0xF3, 0x6D, 0x28, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0xED, 0x48, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x09, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x88, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x18, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0xED, 0x18, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x18, 0x1E, 0x49, 1, 6],
                            [0x62, 0xF3, 0x6C, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6E, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6F, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0xEC, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xF1, 0x6D, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xF2, 0x6D, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x00, 0x1E, 0xCB, 6],
                            [0x62, 0xB3, 0x6D, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0x73, 0x6D, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xE3, 0x6D, 0x08, 0x1E, 0xCB, 6],
                            [0x62, 0xF3, 0x6D, 0x08, 0x1F, 0xCB, 6],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x1E, 0xCB, 6],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x1E, 0xCB, 6],
                            [0xC5, 0xF9, 0x1E, 0xCB, 6]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                src1, src2 = SRC[name]
                for pred in range(8):
                    with self.subTest(mod=mod.__name__, op=name,
                                      pred=pred):
                        r = raw[:-1] + [pred]
                        m = run(mod, r, {2: src1, 3: src2},
                                k={1: OLDK})
                        self.assertEqual(m.k[1], EXPECT[name][pred])
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, HIGH[name], {10: src1, 9: src2},
                            k={7: OLDK})
                    self.assertEqual(m.k[7], EXPECT[name][1])
                    m = run(mod, MEM[name], {2: src1}, {1: 0x1000},
                            {0x1010: src2}, k={1: OLDK})
                    self.assertEqual(m.k[1], EXPECT[name][2])
            with self.subTest(mod=mod.__name__, op="sib"):
                m = run(mod, SIB, {2: D1}, {8: 0x1000, 0: 0},
                        {0x1010: D2}, k={1: OLDK})
                self.assertEqual(m.k[1], EXPECT["vpcmpud"][5])
            with self.subTest(mod=mod.__name__, op="imm-high"):
                # imm8 bits 7:3 ignored: F9 = LT (k=2), FF = TRUE.
                for imm, want in ((0xF9, 2), (0xFF, 15)):
                    r = CASES["vpcmpud"][:-1] + [imm]
                    m = run(mod, r, {2: D1, 3: D2}, k={1: OLDK})
                    self.assertEqual(m.k[1], want)


if __name__ == "__main__":
    unittest.main()
