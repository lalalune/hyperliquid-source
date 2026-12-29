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


# vmaxsd xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xEF, 0x8A if z else 0x0A, 0x5F, 0xCB]


HIGH = [0x62, 0x51, 0xAF, 0x0F, 0x5F, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0xAF, 0x8F, 0x5F, 0xCB]
MEM = [0x62, 0xF1, 0xEF, 0x0A, 0x5F, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM8 = [0x62, 0xF1, 0xEF, 0x0A, 0x5F, 0x48, 0x01]  # [rax+8], disp8=1 scaled by 8
MEMNEG = [0x62, 0xF1, 0xEF, 0x0A, 0x5F, 0x48, 0xFF]  # [rax-8]
SIB = [0x62, 0xB1, 0xEF, 0x0B, 0x5F, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0xF7, 0x0A, 0x5F, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0xEF, 0x0A, 0x5F, 0xC9]  # xmm1{k2}, xmm2, xmm1
W0 = [0x62, 0xF1, 0x6F, 0x0A, 0x5F, 0xCB]  # EVEX.W=0 with pp=F2, native #UD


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
                                 ("vmaxsd", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 8))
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
                for raw in (W0,
                            [0x62, 0xF1, 0xEF, 0x08, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x88, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x2A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x4A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x6A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x1A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x1A, 0x5F, 0x08],
                            [0x62, 0xF1, 0xEF, 0x02, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEB, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF0, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF5, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x5D, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xE1, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xB1, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x66, 0x62, 0xF1, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x48, 0x62, 0xF1, 0xEF, 0x0A, 0x5F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, exact float64 values:
        # old dest [10, -7], first source
        # [1, 100], second source [3, 200]
        # (low, upper), so mask bit 0 set
        # gives [3, 100] (low max(1, 3), upper
        # copied from first source); bit 0
        # clear keeps old dest low 10
        # merging or 0 zeroing, upper 100
        # either way. Second set gives
        # [4, 100] set, [10, 100] merging,
        # [0, 100] zeroing.
        a = [10.0, -7.0]
        s1 = [1.0, 100.0]
        s2 = [3.0, 200.0]
        p = [3.0, 100.0]
        a2 = [10.0, 9.0]
        s12 = [1.5, 100.0]
        s22 = [4.0, 200.0]
        p2 = [4.0, 100.0]
        def select(mask, zero, old=a, summed=p, first=s1):
            return [summed[0] if mask & 1
                    else (0.0 if zero else old[0]), first[1]]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_doubles(a), 2: pack_doubles(s1),
                                 3: pack_doubles(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_doubles(select(mask, z)),
                                         (mask, z))
                m = run(mod, base(), {1: pack_doubles(a),
                                      2: pack_doubles(s1),
                                      3: pack_doubles(s2)}, k={2: 0x04})
                self.assertEqual(m.xmm[1], pack_doubles(select(0, 0)))
                m = run(mod, base(), {1: pack_doubles(a),
                                      2: pack_doubles(s1),
                                      3: pack_doubles(s2)}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_doubles(p))
                m = run(mod, base(), {1: pack_doubles(a2),
                                      2: pack_doubles(s12),
                                      3: pack_doubles(s22)}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_doubles(p2))
                m = run(mod, base(z=1), {1: pack_doubles(a2),
                                         2: pack_doubles(s12),
                                         3: pack_doubles(s22)}, k={2: 0x0})
                self.assertEqual(m.xmm[1],
                                 pack_doubles(select(0x0, 1, a2, p2, s12)))
                m = run(mod, HIGH, {9: pack_doubles(a),
                                    10: pack_doubles(s1),
                                    11: pack_doubles(s2)}, k={7: 1})
                self.assertEqual(m.xmm[9], pack_doubles(p))
                m = run(mod, HIGH_Z, {9: pack_doubles(a),
                                      10: pack_doubles(s1),
                                      11: pack_doubles(s2)}, k={7: 0})
                self.assertEqual(m.xmm[9], pack_doubles(select(0, 1)))
                m = run(mod, MEM, {1: pack_doubles(a),
                                   2: pack_doubles(s1)},
                        {0: 0x1000}, {0x1000: pack_doubles(s2)}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_doubles(p))
                m = run(mod, MEM8, {1: pack_doubles(a),
                                    2: pack_doubles(s1)},
                        {0: 0x1000},
                        {0x1008: pack_doubles([10.0, 0.0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([10.0, 100.0]))
                m = run(mod, MEMNEG, {1: pack_doubles(a),
                                      2: pack_doubles(s1)},
                        {0: 0x1000},
                        {0x0FF8: pack_doubles([10.0, 0.0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([10.0, 100.0]))
                m = run(mod, SIB, {1: pack_doubles(a),
                                   2: pack_doubles(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_doubles(s2)}, k={3: 1})
                self.assertEqual(m.xmm[1], pack_doubles(p))
                m = run(mod, ALIAS1, {1: pack_doubles([2.0, -7.0]),
                                      3: pack_doubles(s2)}, k={2: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([3.0, -7.0]))
                m = run(mod, ALIAS2, {1: pack_doubles([2.0, -7.0]),
                                      2: pack_doubles(s1)}, k={2: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([2.0, 100.0]))
                # MAX selection semantics, raw
                # low bits with upper from src1:
                # NaN in either source yields
                # the second source exactly
                # (sNaN payload preserved),
                # equal signed zeros yield the
                # second zero, subnormals and
                # infinities compare normally.
                hi = pack_doubles([0.0, 100.0])
                for xbits, ybits, want in (
                        (0x7FF8000000000001, 0x4008000000000000,
                         0x4008000000000000),
                        (0x4008000000000000, 0x7FF8000000000002,
                         0x7FF8000000000002),
                        (0x4008000000000000, 0x7FF4000000000002,
                         0x7FF4000000000002),
                        (0x8000000000000000, 0x0, 0x0),
                        (0x0, 0x8000000000000000,
                         0x8000000000000000),
                        (0x1, 0x2, 0x2),
                        (0x2, 0x1, 0x2),
                        (0x7FF0000000000000, 0x4008000000000000,
                         0x7FF0000000000000),
                        (0xC014000000000000, 0xC000000000000000,
                         0xC000000000000000)):
                    m = run(mod, base(),
                            {1: pack_doubles(a),
                             2: hi | xbits, 3: ybits}, k={2: 1})
                    self.assertEqual(m.xmm[1], hi | want,
                                     (hex(xbits), hex(ybits)))


if __name__ == "__main__":
    unittest.main()
