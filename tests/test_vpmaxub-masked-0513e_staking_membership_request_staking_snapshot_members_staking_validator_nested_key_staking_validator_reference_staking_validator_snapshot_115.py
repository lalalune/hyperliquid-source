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


# vpmaxub xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6D, 0x8A if z else 0x0A, 0xDE, 0xCB]


HIGH = [0x62, 0x51, 0x2D, 0x0F, 0xDE, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0x2D, 0x8F, 0xDE, 0xCB]
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0xDE, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6D, 0x0A, 0xDE, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0x6D, 0x0A, 0xDE, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0xDE, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0x75, 0x0A, 0xDE, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0x6D, 0x0A, 0xDE, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF1, 0xED, 0x0A, 0xDE, 0xCB]  # EVEX.W=1, separate native variant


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
                                 ("vpmaxub", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                            [0x62, 0xF1, 0x6D, 0x08, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xDE, 0x08],
                            [0x62, 0xF1, 0x6D, 0x2A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x02, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xDF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0A, 0xDE, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x0A, 0xDE, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x0A, 0xDE, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x0A, 0xDE, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest bytes a,
        # sources s1/s2, unsigned byte
        # maximum p = max(s1, s2) per lane.
        a = list(range(0xA0, 0xB0))
        s1 = [0x64, 0x01, 0x02, 0xFF, 0xFE, 0x80, 0x7F, 0xC8,
              0x14, 0xFA, 0x28, 0xFF, 0x3C, 0xB4, 0x50, 0xBE]
        s2 = [0x1E, 0x00, 0x01, 0xFF, 0x01, 0x80, 0x81, 0x0F,
              0x19, 0x23, 0x2D, 0x37, 0x41, 0x4B, 0x55, 0x5F]
        p = [max(x, y) for x, y in zip(s1, s2)]
        self.assertEqual(pack_bytes(p),
                         0xBE55B441FF2DFA19 << 64 | 0xC88180FEFF020164)
        s1b = [0xFF, 0x00, 0x64, 0xC8, 0x21, 0x42, 0x63, 0x6F,
               0xDE, 0x05, 0xFA, 0x11, 0x22, 0x33, 0x44, 0x55]
        s2b = [0x01, 0xFF, 0x32, 0xC9, 0x0A, 0x43, 0x1E, 0x70,
               0x64, 0x06, 0xC8, 0x12, 0x14, 0x34, 0x0A, 0x56]
        pb = [max(x, y) for x, y in zip(s1b, s2b)]
        self.assertEqual(pack_bytes(pb),
                         0x5644342212FA06DE << 64 | 0x70634321C964FFFF)
        pm = [max(x, 0x0A) for x in s1]
        self.assertEqual(pack_bytes(pm),
                         0xBE50B43CFF28FA14 << 64 | 0xC87F80FEFF0A0A64)
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0 if zero else a[i])
                    for i in range(16)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 0x8000, 0xFFFF, 0x5555, 0xAAAA, 0x00FF, 0xFF00):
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
                                    11: pack_bytes(s2)}, k={7: 0xFF00})
                self.assertEqual(m.xmm[9], pack_bytes(select(0xFF00, 0)))
                m = run(mod, HIGH_Z, {9: pack_bytes(a), 10: pack_bytes(s1),
                                      11: pack_bytes(s2)}, k={7: 0xFF00})
                self.assertEqual(m.xmm[9], pack_bytes(select(0xFF00, 1)))
                ff = pack_bytes([0x0A] * 16)
                m = run(mod, MEM, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_bytes(pm))
                # disp8 probes: byte 0x96 at +16, byte 0x92 at -16
                m = run(mod, MEM16, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {0: 0x1000}, {0x1010: pack_bytes([0x96] + [0] * 15)},
                        k={2: 1})
                want = a[:]; want[0] = 0x96
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, MEMNEG, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {0: 0x1000}, {0x0FF0: pack_bytes([0x92] + [0] * 15)},
                        k={2: 1})
                want = a[:]; want[0] = 0x92
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, SIB, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 0xFF00})
                want = a[:8] + pm[8:]
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, ALIAS1, {1: pack_bytes(a), 3: pack_bytes(s2)},
                        k={2: 0xFFFF})
                want = [max(x, y) for x, y in zip(a, s2)]
                self.assertEqual(pack_bytes(want),
                                 0xAFAEADACABAAA9A8 << 64 | 0xA7A6A5A4FFA2A1A0)
                self.assertEqual(m.xmm[1], pack_bytes(want))
                m = run(mod, ALIAS2, {1: pack_bytes(a), 2: pack_bytes(s1)},
                        k={2: 0xFFFF})
                want = [max(x, y) for x, y in zip(s1, a)]
                self.assertEqual(pack_bytes(want),
                                 0xBEAEB4ACFFAAFAA8 << 64 | 0xC8A6A5FEFFA2A1A0)
                self.assertEqual(m.xmm[1], pack_bytes(want))


if __name__ == "__main__":
    unittest.main()
