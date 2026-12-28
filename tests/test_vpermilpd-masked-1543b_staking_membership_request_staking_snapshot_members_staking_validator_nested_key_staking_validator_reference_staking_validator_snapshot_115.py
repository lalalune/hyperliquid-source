import pathlib
import struct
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
    machine.k = [1] * 8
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


# vpermilpd xmm1{k2}, xmm3, imm8 (merging); P2 = 0x08 | aaa
def base(aaa=2, z=0, imm=1):
    return [0x62, 0xF3, 0xFD, 0x08 | aaa | (z << 7), 0x05, 0xCB, imm]


HIGH = [0x62, 0x53, 0xFD, 0x0F, 0x05, 0xCB, 0x03]  # xmm9{k7}, xmm11, 3
MEM = [0x62, 0xF3, 0xFD, 0x09, 0x05, 0x08, 0x00]  # xmm1{k1}, [rax], 0
MEM16 = [0x62, 0xF3, 0xFD, 0x8B, 0x05, 0x48, 0x01, 0x01]  # {k3}{z} [rax+16], 1


def alias(imm, z=0):
    return [0x62, 0xF3, 0xFD, 0x09 | (z << 7), 0x05, 0xC9, imm]


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


OLD = pack([111.0, 222.0])
SRC = pack([10.0, 20.0])
# Native permuted lanes per imm8 low bits (old [111, 222], src [10, 20]):
# imm0 -> [10, 10], imm1 -> [20, 10] (swap), imm2 -> [10, 20], imm3 -> [20, 20]
PERM = {0: [10.0, 10.0], 1: [20.0, 10.0], 2: [10.0, 20.0], 3: [20.0, 20.0]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpermilpd_masked", ("x", 1), ("x", 3),
                                  1 | 2 << 8, 7, 16))
                row = dec(mod, base(z=1, imm=0xFD))
                self.assertEqual(row.cc, 0xFD | 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 3 | 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 1 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  1 | 3 << 8 | 1 << 11, 8))
                # unmasked aaa=0, z without mask, EVEX.b,
                # L'L != 00 (256/512/11), V'=0, pp none/F3/F2,
                # W=0, EVEX.vvvv != 1111, m-mmmm 00/0F/0F38,
                # opcode 04/06, dest/src xmm17+, legacy/REX prefix
                for raw in ([0x62, 0xF3, 0xFD, 0x08, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x88, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x1A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x2A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x4A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x6A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x02, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFC, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFE, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFF, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xF5, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x04, 0xCB, 0x01],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x06, 0xCB, 0x01],
                            [0x62, 0xE3, 0xFD, 0x0A, 0x05, 0xCB, 0x01],
                            [0x62, 0xB3, 0xFD, 0x0A, 0x05, 0xCB, 0x01],
                            [0x66, 0x62, 0xF3, 0xFD, 0x0A, 0x05, 0xCB, 0x01],
                            [0x48, 0x62, 0xF3, 0xFD, 0x0A, 0x05, 0xCB, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm in range(4):
                    for k in range(8):
                        # bits above lane 1 ignored (k 4-7 == k 0-3)
                        want_m = [PERM[imm][i] if k >> i & 1 else
                                  [111.0, 222.0][i] for i in range(2)]
                        want_z = [PERM[imm][i] if k >> i & 1 else 0.0
                                  for i in range(2)]
                        m = run(mod, base(imm=imm), {3: SRC, 1: OLD}, k={2: k})
                        self.assertEqual(m.xmm[1], pack(want_m), (imm, k))
                        m = run(mod, base(z=1, imm=imm), {3: SRC, 1: OLD},
                                k={2: k})
                        self.assertEqual(m.xmm[1], pack(want_z), (imm, k))
                # upper imm8 bits ignored (native 252/253/255/4/128)
                for imm, want in ((252, [10.0, 10.0]), (253, [20.0, 10.0]),
                                  (255, [20.0, 20.0]), (4, [10.0, 10.0]),
                                  (128, [10.0, 10.0])):
                    m = run(mod, base(imm=imm), {3: SRC, 1: OLD}, k={2: 3})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                # bitwise: NaN payloads moved unchanged, never quieted
                nan = pack_bits([0x7FF0000000000001, 0xFFF8000000000002])
                m = run(mod, base(imm=1), {3: nan, 1: OLD}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFF8000000000002, 0x7FF0000000000001]))
                m = run(mod, base(imm=3), {3: nan, 1: OLD}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFF8000000000002, 0x406BC00000000000]))
                m = run(mod, base(z=1, imm=0), {3: nan, 1: OLD}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0x7FF0000000000001]))
                # high regs and writemask
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 2})
                self.assertEqual(m.xmm[9], pack([111.0, 20.0]))
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 5})
                self.assertEqual(m.xmm[9], pack([20.0, 222.0]))
                # memory sources
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: SRC}, k={1: 1})
                self.assertEqual(m.xmm[1], pack([10.0, 222.0]))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]), 0x1010: SRC}, k={3: 2})
                self.assertEqual(m.xmm[1], pack([0.0, 10.0]))
                # alias dest=src (native vectors)
                m = run(mod, alias(2), {1: SRC}, k={1: 1})
                self.assertEqual(m.xmm[1], pack([10.0, 20.0]))
                m = run(mod, alias(1, z=1), {1: SRC}, k={1: 2})
                self.assertEqual(m.xmm[1], pack([0.0, 10.0]))
                m = run(mod, alias(1), {1: SRC}, k={1: 0})
                self.assertEqual(m.xmm[1], SRC)


if __name__ == "__main__":
    unittest.main()
