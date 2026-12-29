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


# vfnmsub213pd xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x8A if z else 0x0A, 0xAE, 0xCB]


HIGH = [0x62, 0x52, 0xAD, 0x0F, 0xAE, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0xAD, 0x8F, 0xAE, 0xCB]
MEM = [0x62, 0xF2, 0xED, 0x0A, 0xAE, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x0A, 0xAE, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0xED, 0x0A, 0xAE, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0xED, 0x0B, 0xAE, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0xAE, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0xAE, 0xC9]  # xmm1{k2}, xmm2, xmm1
W0 = [0x62, 0xF2, 0x6D, 0x0A, 0xAE, 0xCB]  # EVEX.W=0 vfnmsub213ps, executes natively, separate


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
                                 ("vfnmsub213pd", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                for raw in (W0,
                            [0x62, 0xF2, 0xED, 0x08, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0xAE, 0x08],
                            [0x62, 0xF2, 0xED, 0x02, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF6, 0xED, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0xAF, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0xAC, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x9E, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0xBE, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0xAE, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0xAE, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0xAE, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0xAE, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, exact float64 values:
        # dest a = [2, -3], first multiplicand
        # s1 = [1, 4], subtrahend s2 = [3, 2], so
        # a set lane gives -(s1*a)-s2 = [-5, 10]; a
        # clear lane keeps a merging or is 0
        # zeroing. Second set a2/s12/s22 gives
        # [-4.75, 1.5] when fully set.
        a = [2.0, -3.0]
        s1 = [1.0, 4.0]
        s2 = [3.0, 2.0]
        p = [-5.0, 10.0]
        a2 = [1.5, -2.0]
        s12 = [0.5, 1.0]
        s22 = [4.0, 0.5]
        p2 = [-4.75, 1.5]
        def select(mask, zero, old=a, fused=p):
            return [fused[i] if (mask >> i) & 1
                    else (0.0 if zero else old[i])
                    for i in range(2)]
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
                # mask bits above lane 1 ignored
                m = run(mod, base(), {1: pack_doubles(a),
                                      2: pack_doubles(s1),
                                      3: pack_doubles(s2)}, k={2: 0x04})
                self.assertEqual(m.xmm[1], pack_doubles(a))
                m = run(mod, base(), {1: pack_doubles(a),
                                      2: pack_doubles(s1),
                                      3: pack_doubles(s2)}, k={2: 0x07})
                self.assertEqual(m.xmm[1], pack_doubles(p))
                m = run(mod, base(), {1: pack_doubles(a),
                                      2: pack_doubles(s1),
                                      3: pack_doubles(s2)}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_doubles(p))
                m = run(mod, base(), {1: pack_doubles(a2),
                                      2: pack_doubles(s12),
                                      3: pack_doubles(s22)}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_doubles(p2))
                m = run(mod, base(), {1: pack_doubles(a2),
                                      2: pack_doubles(s12),
                                      3: pack_doubles(s22)}, k={2: 0x2})
                self.assertEqual(m.xmm[1],
                                 pack_doubles(select(0x2, 0, a2, p2)))
                m = run(mod, HIGH, {9: pack_doubles(a),
                                    10: pack_doubles(s1),
                                    11: pack_doubles(s2)}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_doubles(select(2, 0)))
                m = run(mod, HIGH_Z, {9: pack_doubles(a),
                                      10: pack_doubles(s1),
                                      11: pack_doubles(s2)}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_doubles(select(2, 1)))
                m = run(mod, MEM, {1: pack_doubles(a),
                                   2: pack_doubles(s1)},
                        {0: 0x1000}, {0x1000: pack_doubles(s2)}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_doubles(p))
                # native disp8 probes: lane0 subtrahend 10
                # at +16 / -16 gives -(1*2)-10 = -12, rest merge
                m = run(mod, MEM16, {1: pack_doubles(a),
                                     2: pack_doubles(s1)},
                        {0: 0x1000},
                        {0x1010: pack_doubles([10.0, 0.0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([-12.0, -3.0]))
                m = run(mod, MEMNEG, {1: pack_doubles(a),
                                      2: pack_doubles(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_doubles([10.0, 0.0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([-12.0, -3.0]))
                m = run(mod, SIB, {1: pack_doubles(a),
                                   2: pack_doubles(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_doubles(s2)}, k={3: 2})
                self.assertEqual(m.xmm[1],
                                 pack_doubles(select(2, 0)))
                m = run(mod, ALIAS1, {1: pack_doubles(a),
                                      3: pack_doubles(s2)}, k={2: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([-7.0, -11.0]))
                m = run(mod, ALIAS2, {1: pack_doubles(a),
                                      2: pack_doubles(s1)}, k={2: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack_doubles([-4.0, 15.0]))


if __name__ == "__main__":
    unittest.main()
