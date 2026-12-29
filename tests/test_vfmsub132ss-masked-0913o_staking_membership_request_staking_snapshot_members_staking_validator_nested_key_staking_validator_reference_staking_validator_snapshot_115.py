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


# vfmsub132ss xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x9B, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x9B, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0x2D, 0x8F, 0x9B, 0xCB]
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x9B, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM4 = [0x62, 0xF2, 0x6D, 0x0A, 0x9B, 0x48, 0x01]  # [rax+4], disp8=1 scaled by 4
MEMNEG = [0x62, 0xF2, 0x6D, 0x0A, 0x9B, 0x48, 0xFF]  # [rax-4]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x9B, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0x75, 0x0A, 0x9B, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x9B, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF2, 0xED, 0x0A, 0x9B, 0xCB]  # EVEX.W=1 vfmsub132sd, executes natively, separate


def pack_floats(values):
    result = 0
    for lane, value in enumerate(values):
        bits = struct.unpack("<I", struct.pack("<f", value))[0]
        result |= bits << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vfmsub132ss", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 4))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 4, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in (W1,
                            [0x62, 0xF2, 0x6D, 0x08, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x9B, 0x08],
                            [0x62, 0xF2, 0x6D, 0x02, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x99, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xAB, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xBB, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x9B, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x9B, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x9B, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x9B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, exact float32 values:
        # dest a low = 2, upper lanes 10/20/30,
        # subtrahend s1 low = 1, second
        # multiplicand s2 low = 3, so a set
        # mask bit 0 gives 2*3-1 = 5 in the low
        # lane with bits 127:32 preserved; a
        # clear bit 0 keeps 2 merging or 0
        # zeroing, upper lanes still preserved.
        a = [2.0, 10.0, 20.0, 30.0]
        s1 = [1.0, 100.0, 200.0, 300.0]
        s2 = [3.0, 7.0, 7.0, 7.0]
        p = [5.0, 10.0, 20.0, 30.0]
        a2 = [1.5, 10.0, 20.0, 30.0]
        s12 = [0.5, 0.0, 0.0, 0.0]
        s22 = [4.0, 0.0, 0.0, 0.0]
        p2 = [5.5, 10.0, 20.0, 30.0]
        def select(mask, zero, old=a, fused=p):
            return [fused[0] if mask & 1
                    else (0.0 if zero else old[0])] + old[1:]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_floats(a), 2: pack_floats(s1),
                                 3: pack_floats(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_floats(select(mask, z)),
                                         (mask, z))
                # mask bits above bit 0 ignored
                m = run(mod, base(), {1: pack_floats(a),
                                      2: pack_floats(s1),
                                      3: pack_floats(s2)}, k={2: 0xFE})
                self.assertEqual(m.xmm[1], pack_floats(a))
                m = run(mod, base(z=1), {1: pack_floats(a),
                                         2: pack_floats(s1),
                                         3: pack_floats(s2)}, k={2: 0xFE})
                self.assertEqual(m.xmm[1],
                                 pack_floats(select(0, 1)))
                m = run(mod, base(), {1: pack_floats(a),
                                      2: pack_floats(s1),
                                      3: pack_floats(s2)}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_floats(p))
                m = run(mod, base(), {1: pack_floats(a2),
                                      2: pack_floats(s12),
                                      3: pack_floats(s22)}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_floats(p2))
                m = run(mod, HIGH, {9: pack_floats(a),
                                    10: pack_floats(s1),
                                    11: pack_floats(s2)}, k={7: 1})
                self.assertEqual(m.xmm[9], pack_floats(p))
                m = run(mod, HIGH_Z, {9: pack_floats(a),
                                      10: pack_floats(s1),
                                      11: pack_floats(s2)}, k={7: 0})
                self.assertEqual(m.xmm[9],
                                 pack_floats(select(0, 1)))
                m = run(mod, MEM, {1: pack_floats(a),
                                   2: pack_floats(s1)},
                        {0: 0x1000}, {0x1000: pack_floats(s2)}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_floats(p))
                # native disp8 probes: mem32 src2 10 at
                # +4 / -4 gives 2*10-1 = 19, upper kept
                m = run(mod, MEM4, {1: pack_floats(a),
                                     2: pack_floats(s1)},
                        {0: 0x1000},
                        {0x1004: pack_floats([10.0, 0.0, 0.0, 0.0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1],
                                 pack_floats([19.0, 10.0, 20.0, 30.0]))
                m = run(mod, MEMNEG, {1: pack_floats(a),
                                       2: pack_floats(s1)},
                        {0: 0x1000},
                        {0x0FFC: pack_floats([10.0, 0.0, 0.0, 0.0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1],
                                 pack_floats([19.0, 10.0, 20.0, 30.0]))
                m = run(mod, SIB, {1: pack_floats(a),
                                   2: pack_floats(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_floats(s2)}, k={3: 1})
                self.assertEqual(m.xmm[1], pack_floats(p))
                m = run(mod, ALIAS1, {1: pack_floats(a),
                                      3: pack_floats(s2)}, k={2: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack_floats([4.0, 10.0, 20.0, 30.0]))
                m = run(mod, ALIAS2, {1: pack_floats(a),
                                      2: pack_floats(s1)}, k={2: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack_floats([3.0, 10.0, 20.0, 30.0]))
                # inf times zero gives canonical QNaN low
                m = run(mod, base(),
                        {1: pack_floats([float("inf")] + a[1:]),
                         2: pack_floats(s1),
                         3: pack_floats([0.0, 0.0, 0.0, 0.0])},
                        k={2: 0x1})
                self.assertEqual(m.xmm[1],
                                 0x7FC00000 | (pack_floats(a)
                                               & ~0xFFFFFFFF))


if __name__ == "__main__":
    unittest.main()
