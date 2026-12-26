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


# dest xmm1, SRC1 xmm2 (vvvv), SRC2 xmm3 (is4), addend xmm4 (r/m), W=1
CASES = {'vfnmaddps': [0xC4, 0xE3, 0xE9, 0x78, 0xCC, 0x30],
         'vfnmaddpd': [0xC4, 0xE3, 0xE9, 0x79, 0xCC, 0x30],
         'vfnmaddss': [0xC4, 0xE3, 0xE9, 0x7A, 0xCC, 0x30],
         'vfnmaddsd': [0xC4, 0xE3, 0xE9, 0x7B, 0xCC, 0x30]}


def pack_ps(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= struct.unpack("<I", struct.pack("<f", lane))[0] << (32 * i)
    return value


def pack_pd(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= struct.unpack("<Q", struct.pack("<d", lane))[0] << (64 * i)
    return value


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 4))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.target, 3 | 16)
                    self.assertEqual(row.size, 6)
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:-1] + [0x31])
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xC4, 0xE3, 0xED, raw[3], 0xCC, 0x30])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0xC4, 0x63, 0xE9, 0x78, 0xCC, 0xA0])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.target, 10 | 16)
                row = dec(mod, [0xC4, 0xE3, 0x69, 0x78, 0x08, 0x40])
                self.assertEqual(row.target, 4)
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES["vfnmaddps"],
                        {2: pack_ps([2.0, 3.0, 4.0, 5.0]),
                         3: pack_ps([10.0, 10.0, 10.0, 10.0]),
                         4: pack_ps([1.0, 1.0, 1.0, 1.0])})
                self.assertEqual(m.xmm[1],
                                 pack_ps([-19.0, -29.0, -39.0, -49.0]))
                m = run(mod, CASES["vfnmaddpd"],
                        {2: pack_pd([2.0, 3.0]),
                         3: pack_pd([10.0, 10.0]),
                         4: pack_pd([1.0, 1.0])})
                self.assertEqual(m.xmm[1], pack_pd([-19.0, -29.0]))
                # Scalar: upper bits copied from SRC1 (xmm2).
                upper = 0x0123456789ABCDEFFEDCBA9876543210
                m = run(mod, CASES["vfnmaddss"],
                        {2: (upper & ~0xFFFFFFFF) | f32(2.0),
                         3: f32(10.0), 4: f32(1.0)})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFF) | f32(-19.0))
                m = run(mod, CASES["vfnmaddsd"],
                        {2: (upper & ~((1 << 64) - 1)) | f64(2.0),
                         3: f64(10.0), 4: f64(1.0)})
                self.assertEqual(m.xmm[1],
                                 (upper & ~((1 << 64) - 1)) | f64(-19.0))
                # W=1 memory addend (ps) and W=0 memory SRC2 (ps).
                m = run(mod, [0xC4, 0xE3, 0xE9, 0x78, 0x08, 0x30],
                        {2: pack_ps([2.0, 3.0, 4.0, 5.0]),
                         3: pack_ps([10.0, 10.0, 10.0, 10.0])},
                        {0: 0x1000},
                        {0x1000: pack_ps([1.0, 1.0, 1.0, 1.0])})
                self.assertEqual(m.xmm[1],
                                 pack_ps([-19.0, -29.0, -39.0, -49.0]))
                m = run(mod, [0xC4, 0xE3, 0x69, 0x78, 0x08, 0x40],
                        {2: pack_ps([2.0, 3.0, 4.0, 5.0]),
                         4: pack_ps([1.0, 1.0, 1.0, 1.0])},
                        {0: 0x1000},
                        {0x1000: pack_ps([10.0, 10.0, 10.0, 10.0])})
                self.assertEqual(m.xmm[1],
                                 pack_ps([-19.0, -29.0, -39.0, -49.0]))
                # Scalar memory r/m reads only m32/m64: sentinel
                # bytes past the scalar source must not leak in.
                m = run(mod, [0xC4, 0xE3, 0xE9, 0x7A, 0x08, 0x30],
                        {2: (upper & ~0xFFFFFFFF) | f32(2.0),
                         3: f32(10.0)},
                        {0: 0x1000},
                        {0x1000: f32(1.0) | (0xFFFFFFFF << 32)})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFF) | f32(-19.0))
                # W=0 scalar double: [rax] is SRC2, is4 xmm4 addend.
                m = run(mod, [0xC4, 0xE3, 0x69, 0x7B, 0x08, 0x40],
                        {2: (upper & ~((1 << 64) - 1)) | f64(2.0),
                         4: f64(1.0)},
                        {0: 0x1000},
                        {0x1000: f64(10.0) | (0xFFFFFFFFFFFFFFFF << 64)})
                self.assertEqual(m.xmm[1],
                                 (upper & ~((1 << 64) - 1)) | f64(-19.0))
                # Extended dest/is4 execute.
                m = run(mod, [0xC4, 0x63, 0xE9, 0x78, 0xCC, 0xA0],
                        {2: pack_ps([2.0, 3.0, 4.0, 5.0]),
                         10: pack_ps([10.0, 10.0, 10.0, 10.0]),
                         4: pack_ps([1.0, 1.0, 1.0, 1.0])})
                self.assertEqual(m.xmm[9],
                                 pack_ps([-19.0, -29.0, -39.0, -49.0]))

if __name__ == "__main__":
    unittest.main()
