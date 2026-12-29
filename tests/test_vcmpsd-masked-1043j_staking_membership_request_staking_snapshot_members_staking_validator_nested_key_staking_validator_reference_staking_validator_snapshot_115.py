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
    machine.k = [0xFFFF] * 8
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


# vcmpsd k1{k2}, xmm2, xmm3, imm8
def base(imm=0):
    return [0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0xCB, imm]


HIGH = [0x62, 0xD1, 0xAF, 0x0F, 0xC2, 0xCB, 31]  # k1{k7}, xmm10, xmm11, 31
MEM = [0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0x08, 5]  # k1{k2}, xmm2, [rax], 5
MEM8 = [0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0x48, 0x01, 1]  # [rax+8] disp8=1 scaled by 8, imm 1
MEMNEG = [0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0x48, 0xFF, 1]  # [rax-8], imm 1
SIB = [0x62, 0xB1, 0xEF, 0x0B, 0xC2, 0x0C, 0x01, 0]  # k1{k3}, xmm2, [rcx+r8], 0
ALIAS = [0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0xD3, 0]  # k2{k2}, xmm2, xmm3, 0
W0 = [0x62, 0xF1, 0x6F, 0x0A, 0xC2, 0xCB, 0]  # EVEX.W=0 with pp=F2, native #UD


def pack_doubles(values):
    result = 0
    for lane, value in enumerate(values):
        bits = struct.unpack("<Q", struct.pack("<d", value))[0]
        result |= bits << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcmpsd", ("k", 1), ("x", 3), 2 | 2 << 12, 7, 8))
                row = dec(mod, base(imm=0xE5))
                self.assertEqual(row.cc, 2 | 0xE5 << 4 | 2 << 12)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("x", 11), 10 | 31 << 4 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False), 2 | 5 << 4 | 2 << 12))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 8, False), 8))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                row = dec(mod, ALIAS)
                self.assertEqual(row.a, ("k", 2))
                for raw in (W0,
                            [0x62, 0xF1, 0xEF, 0x08, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEF, 0x8A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEF, 0x2A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEF, 0x4A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEF, 0x6A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEF, 0x1A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEF, 0x1A, 0xC2, 0x08, 0],
                            [0x62, 0xF1, 0xEF, 0x02, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEE, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEC, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xF1, 0xEB, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xF0, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xF2, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xF3, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xF5, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0x71, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xE1, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x62, 0xB1, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x66, 0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0xCB, 0],
                            [0x48, 0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors for every imm8
        # predicate 0-31 (mask bit 0 set,
        # old destination k1=0xFFFF, so
        # higher destination bits are
        # zeroed in every case):
        nan = float("nan")
        cases = ((1.0, 2.0, "0110100101101001" * 2),
                 (2.0, 1.0, "0000111100001111" * 2),
                 (1.0, 1.0, "1010010110100101" * 2),
                 (nan, 1.0, "0001111011100001" * 2),
                 (1.0, nan, "0001111011100001" * 2),
                 (-0.0, 0.0, "1010010110100101" * 2),
                 (float("inf"), 1.0, "0000111100001111" * 2))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for x, y, expected in cases:
                    for imm in range(32):
                        m = run(mod, base(imm=imm),
                                {2: pack_doubles([x, 999.0]),
                                 3: pack_doubles([y, -999.0])},
                                k={1: 0xFFFF, 2: 1})
                        self.assertEqual(m.k[1], int(expected[imm]),
                                         (x, y, imm))
                # Mask bit 0 clear zeroes the
                # whole destination (no merging,
                # no zeroing bit), mask bits
                # above bit 0 are ignored, and
                # imm8[7:5] is ignored.
                for mask in (0, 2, 0xFFFE):
                    m = run(mod, base(imm=0),
                            {2: pack_doubles([1.0, 0.0]),
                             3: pack_doubles([1.0, 0.0])},
                            k={1: 0xFFFF, 2: mask})
                    self.assertEqual(m.k[1], 0, mask)
                for mask in (1, 3, 0xFFFF):
                    m = run(mod, base(imm=0),
                            {2: pack_doubles([1.0, 0.0]),
                             3: pack_doubles([1.0, 0.0])},
                            k={1: 0xFFFF, 2: mask})
                    self.assertEqual(m.k[1], 1, mask)
                m = run(mod, base(imm=0xE0),
                        {2: pack_doubles([1.0, 0.0]),
                         3: pack_doubles([1.0, 0.0])}, k={2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, base(imm=0xFF),
                        {2: pack_doubles([nan, 0.0]),
                         3: pack_doubles([1.0, 0.0])}, k={2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, HIGH, {10: pack_doubles([1.0, 0.0]),
                                    11: pack_doubles([2.0, 0.0])},
                        k={1: 0xFFFF, 7: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, MEM, {2: pack_doubles([1.0, 0.0])},
                        {0: 0x1000},
                        {0x1000: pack_doubles([2.0, 0.0])}, k={2: 1})
                self.assertEqual(m.k[1], 0)
                m = run(mod, MEM8, {2: pack_doubles([1.0, 0.0])},
                        {0: 0x1000},
                        {0x1008: pack_doubles([2.0, 0.0])}, k={2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, MEMNEG, {2: pack_doubles([1.0, 0.0])},
                        {0: 0x1000},
                        {0x0FF8: pack_doubles([2.0, 0.0])}, k={2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, SIB, {2: pack_doubles([1.0, 0.0])},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_doubles([1.0, 0.0])}, k={3: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, ALIAS,
                        {2: pack_doubles([1.0, 0.0]),
                         3: pack_doubles([1.0, 0.0])}, k={2: 1})
                self.assertEqual(m.k[2], 1)
                m = run(mod, ALIAS,
                        {2: pack_doubles([1.0, 0.0]),
                         3: pack_doubles([1.0, 0.0])}, k={2: 0})
                self.assertEqual(m.k[2], 0)


if __name__ == "__main__":
    unittest.main()
