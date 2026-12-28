import pathlib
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


# vpaddusb xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6D, 0x8A if z else 0x0A, 0xDC, 0xCB]


HIGH = [0x62, 0x51, 0x2D, 0x0F, 0xDC, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0x2D, 0x8F, 0xDC, 0xCB]
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0xDC, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6D, 0x0A, 0xDC, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0x6D, 0x0A, 0xDC, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0xDC, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0x75, 0x0A, 0xDC, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0x6D, 0x0A, 0xDC, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF1, 0xED, 0x0A, 0xDC, 0xCB]  # EVEX.W=1, executes natively, separate


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFF) << (8 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpaddusb", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                            [0x62, 0xF1, 0x6D, 0x08, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xDC, 0x08],
                            [0x62, 0xF1, 0x6D, 0x2A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x02, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xDD, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0A, 0xDC, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x0A, 0xDC, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x0A, 0xDC, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x0A, 0xDC, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest bytes a, sources
        # s1/s2, unsigned saturating byte
        # sum p = min(s1 + s2, 255) per lane.
        a = [0xA0 + i for i in range(16)]
        s1 = [100, 1, 2, 255, 254, 128, 127, 200, 20, 250, 40, 255, 60, 180, 80, 190]
        s2 = [30, 0, 1, 255, 1, 128, 129, 15, 25, 35, 45, 55, 65, 75, 85, 95]
        p = [130, 1, 3, 255, 255, 255, 255, 215, 45, 255, 85, 255, 125, 255, 165, 255]
        s1b = [255, 0, 100, 200, 33, 66, 99, 111, 222, 5, 250, 17, 34, 51, 68, 85]
        s2b = [1, 255, 50, 201, 10, 67, 30, 112, 100, 6, 200, 18, 20, 52, 10, 86]
        pb = [255, 255, 150, 255, 43, 133, 129, 223, 255, 11, 255, 35, 54, 103, 78, 171]
        pm = [110, 11, 12, 255, 255, 138, 137, 210, 30, 255, 50, 255, 70, 190, 90, 200]
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0 if zero else a[i])
                    for i in range(16)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 0x8000, 0xFFFF, 0x5555, 0xAAAA, 0x8001):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_bytes(a), 2: pack_bytes(s1),
                                 3: pack_bytes(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_bytes(select(mask, z)), (mask, z))
                # mask bits above lane 15 ignored
                m = run(mod, base(), {1: pack_bytes(a), 2: pack_bytes(s1),
                                      3: pack_bytes(s2)}, k={2: 0x10000})
                self.assertEqual(m.xmm[1], pack_bytes(a))
                m = run(mod, base(), {1: pack_bytes(a), 2: pack_bytes(s1),
                                      3: pack_bytes(s2)}, k={2: 0x1FFFF})
                self.assertEqual(m.xmm[1], pack_bytes(p))
                m = run(mod, base(), {1: pack_bytes(a), 2: pack_bytes(s1b),
                                      3: pack_bytes(s2b)}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_bytes(pb))
                m = run(mod, HIGH, {9: pack_bytes(a), 10: pack_bytes(s1),
                                    11: pack_bytes(s2)}, k={7: 0x8001})
                self.assertEqual(m.xmm[9], pack_bytes(select(0x8001, 0)))
                m = run(mod, HIGH_Z, {9: pack_bytes(a), 10: pack_bytes(s1),
                                      11: pack_bytes(s2)}, k={7: 0x8001})
                self.assertEqual(m.xmm[9], pack_bytes(select(0x8001, 1)))
                ff = pack_bytes([10] * 16)
                m = run(mod, MEM, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 0x8001})
                want = a[:]; want[0] = pm[0]; want[15] = pm[15]
                self.assertEqual(m.xmm[1], pack_bytes(want))
                # native disp8 probes: byte 6 at +16, byte 2 at -16
                m = run(mod, MEM16, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {0: 0x1000}, {0x1010: pack_bytes([6] + [0] * 15)},
                        k={2: 1})
                want = a[:]; want[0] = 106
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, MEMNEG, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {0: 0x1000}, {0x0FF0: pack_bytes([2] + [0] * 15)},
                        k={2: 1})
                want = a[:]; want[0] = 102
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, SIB, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 0x8000})
                want = a[:]; want[15] = pm[15]
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, ALIAS1, {1: pack_bytes(a), 3: pack_bytes(s2)},
                        k={2: 0x8001})
                want = a[:]; want[0] = 190; want[15] = 255
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, ALIAS2, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        k={2: 0x8001})
                want = a[:]; want[0] = 255; want[15] = 255
                self.assertEqual(m.xmm[1], pack_bytes(want))


if __name__ == "__main__":
    unittest.main()
