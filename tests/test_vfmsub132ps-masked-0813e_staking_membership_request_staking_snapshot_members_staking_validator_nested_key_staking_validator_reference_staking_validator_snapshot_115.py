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


# vfmsub132ps xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x9A, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x9A, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0x2D, 0x8F, 0x9A, 0xCB]
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x9A, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x0A, 0x9A, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0x6D, 0x0A, 0x9A, 0x48, 0xFF]  # [rax-16]
BCAST = [0x62, 0xF2, 0x6D, 0x1A, 0x9A, 0x08]  # xmm1{k2}, xmm2, [rax]{1to4}
BCAST16 = [0x62, 0xF2, 0x6D, 0x1A, 0x9A, 0x48, 0x04]  # [rax+16]{1to4}, disp8=4 scaled by 4
BCASTNEG = [0x62, 0xF2, 0x6D, 0x1A, 0x9A, 0x48, 0xFC]  # [rax-16]{1to4}
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x9A, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0x75, 0x0A, 0x9A, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x9A, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF2, 0xED, 0x0A, 0x9A, 0xCB]  # EVEX.W=1 vfmsub132pd, executes natively, separate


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
                                 ("vfmsub132ps", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, BCAST)
                self.assertEqual((row.b, row.cc, row.width),
                                 (("m", 0, None, 1, 0, False), 2 | 1 << 11 | 2 << 12, 4))
                row = dec(mod, BCAST16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, BCASTNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in (W1,
                            [0x62, 0xF2, 0x6D, 0x08, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x3A, 0x9A, 0x08],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x98, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xAA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x9A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native exact vectors: old dest a, src1 s1, src2 s2,
        # p = a * s2 - s1 per lane; mask set -> p, clear ->
        # a merging / 0 zeroing.
        a = [1.5, 2.0, -3.0, 0.5]
        s1 = [1.0, 0.5, 1.0, 2.0]
        s2 = [4.0, 0.25, -2.0, 8.0]
        p = [5.0, 0.0, 5.0, 2.0]
        a2 = [-0.5, 10.0, 0.125, -4.0]
        s1b = [2.0, -1.0, 0.5, 3.0]
        s2b = [2.0, 0.5, 16.0, -0.25]
        p2 = [-3.0, 6.0, 1.5, -2.0]
        pb = [2.0, 3.5, -7.0, -1.0]  # broadcast src2 = 2.0
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0.0 if zero else a[i])
                    for i in range(4)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 8, 15, 5, 10, 9):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_floats(a), 2: pack_floats(s1),
                                 3: pack_floats(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_floats(select(mask, z)), (mask, z))
                # mask bits above lane 3 ignored
                m = run(mod, base(), {1: pack_floats(a), 2: pack_floats(s1),
                                      3: pack_floats(s2)}, k={2: 0x100})
                self.assertEqual(m.xmm[1], pack_floats(a))
                m = run(mod, base(), {1: pack_floats(a), 2: pack_floats(s1),
                                      3: pack_floats(s2)}, k={2: 0x1FF})
                self.assertEqual(m.xmm[1], pack_floats(p))
                m = run(mod, base(), {1: pack_floats(a2), 2: pack_floats(s1b),
                                      3: pack_floats(s2b)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_floats(p2))
                m = run(mod, HIGH, {9: pack_floats(a), 10: pack_floats(s1),
                                    11: pack_floats(s2)}, k={7: 9})
                self.assertEqual(m.xmm[9], pack_floats(select(9, 0)))
                m = run(mod, HIGH_Z, {9: pack_floats(a), 10: pack_floats(s1),
                                      11: pack_floats(s2)}, k={7: 9})
                self.assertEqual(m.xmm[9], pack_floats(select(9, 1)))
                m = run(mod, MEM, {1: pack_floats(a), 2: pack_floats(s1)},
                        {0: 0x1000}, {0x1000: pack_floats(s2)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_floats(p))
                m = run(mod, MEM16, {1: pack_floats(a), 2: pack_floats(s1)},
                        {0: 0x1000},
                        {0x1010: pack_floats([4.0, 0.0, 0.0, 0.0])}, k={2: 1})
                want = a[:]; want[0] = 5.0
                self.assertEqual(m.xmm[1], pack_floats(want))
                m = run(mod, MEMNEG, {1: pack_floats(a), 2: pack_floats(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_floats([4.0, 0.0, 0.0, 0.0])}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_floats(want))
                m = run(mod, BCAST, {1: pack_floats(a), 2: pack_floats(s1)},
                        {0: 0x1000}, {0x1000: pack_floats([2.0, 99.0, 99.0, 99.0])},
                        k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_floats(pb))
                m = run(mod, BCAST16, {1: pack_floats(a), 2: pack_floats(s1)},
                        {0: 0x1000}, {0x1010: pack_floats([2.0, 0.0, 0.0, 0.0])},
                        k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_floats(pb))
                m = run(mod, BCASTNEG, {1: pack_floats(a), 2: pack_floats(s1)},
                        {0: 0x1000}, {0x0FF0: pack_floats([2.0, 0.0, 0.0, 0.0])},
                        k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_floats(pb))
                m = run(mod, SIB, {1: pack_floats(a), 2: pack_floats(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: pack_floats(s2)}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack_floats(p))
                m = run(mod, ALIAS1, {1: pack_floats(a), 3: pack_floats(s2)},
                        k={2: 9})
                want = a[:]; want[0] = 4.5; want[3] = 3.5
                self.assertEqual(m.xmm[1], pack_floats(want))
                m = run(mod, ALIAS2, {1: pack_floats(a), 2: pack_floats(s1)},
                        k={2: 9})
                want = a[:]; want[0] = 1.25; want[3] = -1.75
                self.assertEqual(m.xmm[1], pack_floats(want))


if __name__ == "__main__":
    unittest.main()
