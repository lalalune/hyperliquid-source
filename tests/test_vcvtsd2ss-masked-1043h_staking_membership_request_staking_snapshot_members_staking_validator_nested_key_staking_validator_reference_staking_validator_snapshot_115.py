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


# vcvtsd2ss xmm1{k2}, xmm2, xmm3 (merging / zeroing): dest low = float32(xmm3 low
# float64), dest bits 127:32 = xmm2 bits 127:32
def base(z=0):
    return [0x62, 0xF1, 0xEF, 0x8A if z else 0x0A, 0x5A, 0xCB]


HIGH = [0x62, 0x51, 0xAF, 0x0F, 0x5A, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0xAF, 0x8F, 0x5A, 0xCB]
MEM = [0x62, 0xF1, 0xEF, 0x0A, 0x5A, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM8 = [0x62, 0xF1, 0xEF, 0x0A, 0x5A, 0x48, 0x01]  # [rax+8], disp8=1 scaled by 8
MEMNEG = [0x62, 0xF1, 0xEF, 0x0A, 0x5A, 0x48, 0xFF]  # [rax-8]
SIB = [0x62, 0xB1, 0xEF, 0x0B, 0x5A, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0xF7, 0x0A, 0x5A, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0xEF, 0x0A, 0x5A, 0xC9]  # xmm1{k2}, xmm2, xmm1


def scalar(value, upper):
    bits = struct.unpack("<I", struct.pack("<f", value))[0]
    return upper | bits


def dscalar(value, upper):
    bits = struct.unpack("<Q", struct.pack("<d", value))[0]
    return (upper & ~0xFFFFFFFFFFFFFFFF) | bits


UPPER = 0x1122334455667788DEADBEEF00000000
SRC_UPPER = 0xAAAAAAAAAAAAAA22BBBBBBBB00000000
RM_UPPER = 0xCCCCCCCCCCCCCC33DDDDDDDD00000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtsd2ss", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 8))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 8, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in ([0x62, 0xF1, 0x6F, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEB, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x88, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x2A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x4A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x6A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x1A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x1A, 0x5A, 0x08],
                            [0x62, 0xF1, 0xEF, 0x02, 0x5A, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF0, 0xEF, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x58, 0xCB],
                            [0x62, 0xE1, 0xEF, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xB1, 0xEF, 0x0A, 0x5A, 0xCB],
                            [0x66, 0x62, 0xF1, 0xEF, 0x0A, 0x5A, 0xCB],
                            [0x48, 0x62, 0xF1, 0xEF, 0x0A, 0x5A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, exact values, distinctive
        # upper bits per operand: old dest low float32
        # 2.0, first source low 3.0 (unused except its
        # upper bits), second source low float64 10.0,
        # so mask bit 0 set gives float32 10.0; bit 0
        # clear keeps 2.0 merging or 0.0 zeroing; bits
        # 127:32 always come from the first source.
        # Second set first source 4.0, second float64
        # 0.5 gives float32 0.5 when set.
        dest = scalar(2.0, UPPER)
        src1 = scalar(3.0, SRC_UPPER)
        second = dscalar(10.0, RM_UPPER)
        converted = scalar(10.0, SRC_UPPER)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: dest, 2: src1, 3: second}, k={2: mask})
                        want = converted if mask & 1 else scalar(0.0 if z else 2.0, SRC_UPPER)
                        self.assertEqual(m.xmm[1], want, (mask, z))
                m = run(mod, base(), {1: dest,
                                      2: scalar(4.0, SRC_UPPER),
                                      3: dscalar(0.5, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(0.5, SRC_UPPER))
                m = run(mod, HIGH, {9: dest, 10: src1, 11: second}, k={7: 1})
                self.assertEqual(m.xmm[9], converted)
                m = run(mod, HIGH_Z, {9: dest, 10: src1, 11: second}, k={7: 0})
                self.assertEqual(m.xmm[9], scalar(0.0, SRC_UPPER))
                m = run(mod, MEM, {1: dest, 2: src1},
                        {0: 0x1000}, {0x1000: dscalar(10.0, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], converted)
                m = run(mod, MEM8, {1: dest, 2: src1},
                        {0: 0x1000}, {0x1008: dscalar(10.0, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], converted)
                m = run(mod, MEMNEG, {1: dest, 2: src1},
                        {0: 0x1000}, {0x0FF8: dscalar(10.0, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], converted)
                m = run(mod, SIB, {1: dest, 2: src1},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: dscalar(10.0, 0)}, k={3: 1})
                self.assertEqual(m.xmm[1], converted)
                m = run(mod, ALIAS1, {1: dest, 3: second}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(10.0, UPPER))
                m = run(mod, ALIAS2, {1: dest, 2: src1}, k={2: 1})
                self.assertEqual(m.xmm[1], SRC_UPPER | 0xFF800000)
                # Native conversion vectors: float64 bits
                # to float32 bits (NaN quieting/payload,
                # infinities, signed zero, overflow at
                # the halfway value, subnormal results
                # and rounding ties).
                for dbits, low in ((0x7FF8000000000001, 0x7FC00000),
                                   (0x7FF0000000000001, 0x7FC00000),
                                   (0xFFF8123456789ABC, 0xFFC091A2),
                                   (0x7FF0000000000000, 0x7F800000),
                                   (0xFFF0000000000000, 0xFF800000),
                                   (0x8000000000000000, 0x80000000),
                                   (0x0000000000000001, 0x00000000),
                                   (0x3FF0000000000000, 0x3F800000),
                                   (0x3FD5555555555555, 0x3EAAAAAB),
                                   (0x47EFFFFFE0000000, 0x7F7FFFFF),
                                   (0x47EFFFFFEFFFFFFF, 0x7F7FFFFF),
                                   (0x47EFFFFFF0000000, 0x7F800000),
                                   (0xC7EFFFFFF0000000, 0xFF800000),
                                   (0x3690000000000000, 0x00000000),
                                   (0x36A0000000000000, 0x00000001)):
                    m = run(mod, base(), {1: dest, 2: src1,
                                          3: (RM_UPPER & ~0xFFFFFFFFFFFFFFFF) | dbits},
                            k={2: 1})
                    self.assertEqual(m.xmm[1], SRC_UPPER | low, hex(dbits))


if __name__ == "__main__":
    unittest.main()
