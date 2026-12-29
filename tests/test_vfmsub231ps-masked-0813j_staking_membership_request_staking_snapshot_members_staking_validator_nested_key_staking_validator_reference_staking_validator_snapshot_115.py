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


# vfmsub231ps xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0xBA, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0xBA, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0x2D, 0x8F, 0xBA, 0xCB]
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0xBA, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x0A, 0xBA, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0x6D, 0x0A, 0xBA, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0xBA, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0x75, 0x0A, 0xBA, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0xBA, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF2, 0xED, 0x0A, 0xBA, 0xCB]  # EVEX.W=1 vfmsub231pd, executes natively, separate


def pack_f32(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<I", struct.pack("<f", value))[0] << (32 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vfmsub231ps", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in (W1,
                            [0x62, 0xF2, 0x6D, 0x08, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0xBA, 0x08],
                            [0x62, 0xF2, 0x6D, 0x2A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x9A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xAA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xB8, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xBE, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0xBA, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0xBA, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest a, src1, src2;
        # mask set -> src1 * src2 - a, clear -> a
        # merging / 0 zeroing. All values exact in
        # binary32, so no rounding ambiguity.
        a = [1.0, 2.0, 3.0, 4.0]
        s1 = [2.0, 3.0, 4.0, 5.0]
        s2 = [10.0, 20.0, 30.0, 40.0]
        p = [19.0, 58.0, 117.0, 196.0]
        a2 = [0.5, 2.25, -0.0, 0.0]
        s1b = [1.5, 2.5, -0.5, 3.0]
        s2b = [4.0, 0.5, 8.0, -2.0]
        pb = [5.5, -1.0, -4.0, -6.0]
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0.0 if zero else a[i])
                    for i in range(4)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 8, 0xF, 5, 0xA, 9):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_f32(a), 2: pack_f32(s1),
                                 3: pack_f32(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_f32(select(mask, z)), (mask, z))
                # mask bits above lane 3 ignored
                m = run(mod, base(), {1: pack_f32(a), 2: pack_f32(s1),
                                      3: pack_f32(s2)}, k={2: 0x10})
                self.assertEqual(m.xmm[1], pack_f32(a))
                m = run(mod, base(), {1: pack_f32(a), 2: pack_f32(s1),
                                      3: pack_f32(s2)}, k={2: 0x1F})
                self.assertEqual(m.xmm[1], pack_f32(p))
                m = run(mod, base(), {1: pack_f32(a2), 2: pack_f32(s1b),
                                      3: pack_f32(s2b)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_f32(pb))
                m = run(mod, HIGH, {9: pack_f32(a), 10: pack_f32(s1),
                                    11: pack_f32(s2)}, k={7: 9})
                self.assertEqual(m.xmm[9], pack_f32(select(9, 0)))
                m = run(mod, HIGH_Z, {9: pack_f32(a), 10: pack_f32(s1),
                                      11: pack_f32(s2)}, k={7: 9})
                self.assertEqual(m.xmm[9], pack_f32(select(9, 1)))
                m = run(mod, MEM, {1: pack_f32(a), 2: pack_f32(s1)},
                        {0: 0x1000}, {0x1000: pack_f32(s2)}, k={2: 9})
                self.assertEqual(m.xmm[1], pack_f32(select(9, 0)))
                # native disp8 probes: 120.0 at +16, 110.0 at -16
                m = run(mod, MEM16, {1: pack_f32(a), 2: pack_f32(s1)},
                        {0: 0x1000},
                        {0x1010: pack_f32([120.0, 0.0, 0.0, 0.0])},
                        k={2: 1})
                want = a[:]; want[0] = 239.0
                self.assertEqual(m.xmm[1], pack_f32(want))
                m = run(mod, MEMNEG, {1: pack_f32(a), 2: pack_f32(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_f32([110.0, 0.0, 0.0, 0.0])},
                        k={2: 1})
                want = a[:]; want[0] = 219.0
                self.assertEqual(m.xmm[1], pack_f32(want))
                m = run(mod, SIB, {1: pack_f32(a), 2: pack_f32(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_f32(s2)}, k={3: 8})
                want = a[:]; want[3] = 196.0
                self.assertEqual(m.xmm[1], pack_f32(want))
                m = run(mod, ALIAS1, {1: pack_f32(a), 3: pack_f32(s2)},
                        k={2: 9})
                want = a[:]; want[0] = 9.0; want[3] = 156.0
                self.assertEqual(m.xmm[1], pack_f32(want))
                m = run(mod, ALIAS2, {1: pack_f32(a), 2: pack_f32(s1)},
                        k={2: 9})
                want = a[:]; want[0] = 1.0; want[3] = 16.0
                self.assertEqual(m.xmm[1], pack_f32(want))
                # NaN propagation (src1 first, quieted) and
                # indefinite QNaN, native-verified; a NaN in a
                # masked-off lane does not propagate merging.
                m = run(mod, base(),
                        {1: pack_bits([0x7F800001, 0, 0, 0]),
                         2: pack_bits([0x7FA00002, 0, 0, 0]),
                         3: pack_bits([0x7FC00003, 0, 0, 0])}, k={2: 1})
                self.assertEqual(m.xmm[1], 0x7FE00002)
                m = run(mod, base(),
                        {1: pack_f32([float("inf")] * 4),
                         2: pack_f32([2.0] * 4),
                         3: pack_f32([float("inf")] * 4)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits([0xFFC00000] * 4))
                m = run(mod, base(),
                        {1: pack_f32(a),
                         2: pack_bits([0x7FA00002] * 4),
                         3: pack_f32(s2)}, k={2: 0})
                self.assertEqual(m.xmm[1], pack_f32(a))


if __name__ == "__main__":
    unittest.main()
