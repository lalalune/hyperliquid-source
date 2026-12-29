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


# vcmpss k1{k2}, xmm2, xmm3, imm8: dest k1 bit0 = predicate(xmm2 low, xmm3 low)
# AND writemask k2 bit0, higher dest bits zeroed
def base(imm=1):
    return [0x62, 0xF1, 0x6E, 0x0A, 0xC2, 0xCB, imm]


HIGH = [0x62, 0xD1, 0x2E, 0x0F, 0xC2, 0xEB, 0x01]  # k5{k7}, xmm10, xmm11, 1
MEM = [0x62, 0xF1, 0x6E, 0x0A, 0xC2, 0x08, 0x01]  # k1{k2}, xmm2, [rax], 1
MEM4 = [0x62, 0xF1, 0x6E, 0x0A, 0xC2, 0x48, 0x01, 0x01]  # [rax+4] disp8=1 x4
MEMNEG = [0x62, 0xF1, 0x6E, 0x0A, 0xC2, 0x48, 0xFF, 0x01]  # [rax-4]
SIB = [0x62, 0xB1, 0x6E, 0x0C, 0xC2, 0x1C, 0x01, 0x01]  # k3{k4}, xmm2, [rcx+r8], 1
K0 = [0x62, 0xF1, 0x6E, 0x0A, 0xC2, 0xC3, 0x01]  # k0{k2}, xmm2, xmm3, 1
ALIASMASK = [0x62, 0xF1, 0x6E, 0x09, 0xC2, 0xCB, 0x01]  # k1{k1}, xmm2, xmm3, 1

TRUE_PREDS = {
    "lt": (1, 2, 4, 7, 9, 10, 12, 15, 17, 18, 20, 23, 25, 26, 28, 31),
    "gt": (4, 5, 6, 7, 12, 13, 14, 15, 20, 21, 22, 23, 28, 29, 30, 31),
    "eq": (0, 2, 5, 7, 8, 10, 13, 15, 16, 18, 21, 23, 24, 26, 29, 31),
    "unord": (3, 4, 5, 6, 8, 9, 10, 15, 19, 20, 21, 22, 24, 25, 26, 31),
}


def bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcmpss", ("k", 1), ("x", 3),
                                  2 | 2 << 12 | 1 << 16, 7, 4))
                row = dec(mod, base(0xE1))  # imm8 bits 7:5 ignored
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 16)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 5), ("x", 11), 10 | 7 << 12 | 1 << 16))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False),
                                  2 | 2 << 12 | 1 << 16))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 4, False), 8))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 3), ("m", 1, 8, 1, 0, False),
                                  2 | 4 << 12 | 1 << 16))
                row = dec(mod, K0)
                self.assertEqual(row.a, ("k", 0))
                for raw in ([0x62, 0xF1, 0x6E, 0x8A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x08, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x88, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x2A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x4A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x6A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x1A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x1A, 0xC2, 0x08, 0x01],
                            [0x62, 0xF1, 0x6E, 0x02, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0xEE, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6A, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF2, 0x6E, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6E, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF0, 0x6E, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0x71, 0x6E, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xE1, 0x6E, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xB1, 0x6E, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xC6, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x58, 0xCB, 0x01],
                            [0x66, 0x62, 0xF1, 0x6E, 0x0A, 0xC2, 0xCB, 0x01],
                            [0x48, 0x62, 0xF1, 0x6E, 0x0A, 0xC2, 0xCB, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: first source low 3.0, second low 10.0 (lt),
        # swapped (gt), both 5.0 (eq), NaN first source (unord); old
        # destination k1 preset 0xffff / 0xaaaa to prove higher bits
        # are zeroed and a clear writemask bit forces 0.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for relation, x, y in (("lt", bits(3.0), bits(10.0)),
                                       ("gt", bits(10.0), bits(3.0)),
                                       ("eq", bits(5.0), bits(5.0)),
                                       ("unord", 0x7FC00001, bits(1.0))):
                    for pred in range(32):
                        m = run(mod, base(pred), {2: x, 3: y},
                                k={1: 0xFFFF, 2: 1})
                        want = 1 if pred in TRUE_PREDS[relation] else 0
                        self.assertEqual(m.k[1], want, (relation, pred))
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    m = run(mod, base(1), {2: bits(3.0), 3: bits(10.0)},
                            k={1: 0xAAAA, 2: mask})
                    self.assertEqual(m.k[1], 1 if mask & 1 else 0, mask)
                    m = run(mod, base(0), {2: bits(3.0), 3: bits(10.0)},
                            k={1: 0xFFFF, 2: mask})
                    self.assertEqual(m.k[1], 0, mask)
                m = run(mod, base(0xE1), {2: bits(3.0), 3: bits(10.0)},
                        k={1: 0xFFFF, 2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, HIGH, {10: bits(3.0), 11: bits(10.0)},
                        k={5: 0xFFFF, 7: 1})
                self.assertEqual(m.k[5], 1)
                m = run(mod, HIGH, {10: bits(3.0), 11: bits(10.0)},
                        k={5: 0xFFFF, 7: 0})
                self.assertEqual(m.k[5], 0)
                m = run(mod, MEM, {2: bits(3.0)}, {0: 0x1000},
                        {0x1000: bits(10.0)}, k={1: 0xFFFF, 2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, MEM4, {2: bits(3.0)}, {0: 0x1000},
                        {0x1004: bits(10.0)}, k={1: 0xFFFF, 2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, MEMNEG, {2: bits(3.0)}, {0: 0x1000},
                        {0x0FFC: bits(10.0)}, k={1: 0xFFFF, 2: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, SIB, {2: bits(3.0)}, {1: 0x1000, 8: 0x10},
                        {0x1010: bits(10.0)}, k={3: 0xFFFF, 4: 1})
                self.assertEqual(m.k[3], 1)
                m = run(mod, K0, {2: bits(3.0), 3: bits(10.0)},
                        k={0: 0xFFFF, 2: 1})
                self.assertEqual(m.k[0], 1)
                for preset, want in ((1, 1), (0, 0), (0xFFFE, 0), (0xFFFF, 1)):
                    m = run(mod, ALIASMASK, {2: bits(3.0), 3: bits(10.0)},
                            k={1: preset})
                    self.assertEqual(m.k[1], want, hex(preset))
                for x, y, pred, want in ((0x80000000, 0, 0, 1),
                                         (0x80000000, 0, 1, 0),
                                         (0x7F800000, 0x7F800000, 0, 1),
                                         (0x7F800000, 0x7F7FFFFF, 14, 1),
                                         (0x00000001, 0, 14, 1),
                                         (0x00000001, 0, 1, 0),
                                         (0x3F800000, 0x7F800001, 3, 1),
                                         (0x3F800000, 0x7F800001, 0, 0)):
                    m = run(mod, base(pred), {2: x, 3: y},
                            k={1: 0xFFFF, 2: 1})
                    self.assertEqual(m.k[1], want, (hex(x), hex(y), pred))


if __name__ == "__main__":
    unittest.main()
