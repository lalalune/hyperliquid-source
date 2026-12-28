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


# vpmullw xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6D, 0x8A if z else 0x0A, 0xD5, 0xCB]


HIGH = [0x62, 0x51, 0x2D, 0x0F, 0xD5, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0x2D, 0x8F, 0xD5, 0xCB]
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0xD5, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6D, 0x0A, 0xD5, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0x6D, 0x0A, 0xD5, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0xD5, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0x75, 0x0A, 0xD5, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0x6D, 0x0A, 0xD5, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF1, 0xED, 0x0A, 0xD5, 0xCB]  # EVEX.W=1, executes natively, separate


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFF) << (16 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmullw", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                            [0x62, 0xF1, 0x6D, 0x08, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xD5, 0x08],
                            [0x62, 0xF1, 0x6D, 0x2A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x02, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xE5, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x0A, 0xD5, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x0A, 0xD5, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x0A, 0xD5, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest words a, sources
        # s1/s2, low product word
        # product p = (s1 * s2) & 0xFFFF per lane.
        a = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888]
        s1 = [3, 0xFFFF, 0x8000, 0x7FFF, 256, 0x1234, 0, 0x00FF]
        s2 = [5, 2, 2, 2, 256, 0x10, 999, 0x0101]
        p = [0x000F, 0xFFFE, 0x0000, 0xFFFE, 0x0000, 0x2340, 0x0000, 0xFFFF]
        s1b = [0xFFFF, 0x8000, 0x4000, 12345, 0xABCD, 7, 0x0100, 0xFF00]
        s2b = [0xFFFF, 3, 4, 2, 0x10, 0x1111, 0x0100, 0x0010]
        pb = [0x0001, 0x8000, 0x0000, 0x6072, 0xBCD0, 0x7777, 0x0000, 0xF000]
        pm = [0x001E, 0xFFF6, 0x0000, 0xFFF6, 0x0A00, 0xB608, 0x0000, 0x09F6]
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0 if zero else a[i])
                    for i in range(8)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 0x80, 0xFF, 0x55, 0xAA, 0x81):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_words(a), 2: pack_words(s1),
                                 3: pack_words(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_words(select(mask, z)), (mask, z))
                # mask bits above lane 7 ignored
                m = run(mod, base(), {1: pack_words(a), 2: pack_words(s1),
                                      3: pack_words(s2)}, k={2: 0x100})
                self.assertEqual(m.xmm[1], pack_words(a))
                m = run(mod, base(), {1: pack_words(a), 2: pack_words(s1),
                                      3: pack_words(s2)}, k={2: 0x1FF})
                self.assertEqual(m.xmm[1], pack_words(p))
                m = run(mod, base(), {1: pack_words(a), 2: pack_words(s1b),
                                      3: pack_words(s2b)}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_words(pb))
                m = run(mod, HIGH, {9: pack_words(a), 10: pack_words(s1),
                                    11: pack_words(s2)}, k={7: 0x81})
                self.assertEqual(m.xmm[9], pack_words(select(0x81, 0)))
                m = run(mod, HIGH_Z, {9: pack_words(a), 10: pack_words(s1),
                                      11: pack_words(s2)}, k={7: 0x81})
                self.assertEqual(m.xmm[9], pack_words(select(0x81, 1)))
                ff = pack_words([10] * 8)
                m = run(mod, MEM, {1: pack_words(a), 2: pack_words(s1)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 0x81})
                want = a[:]; want[0] = pm[0]; want[7] = pm[7]
                self.assertEqual(m.xmm[1], pack_words(want))
                # native disp8 probes: word 6 at +16, word 2 at -16
                m = run(mod, MEM16, {1: pack_words(a), 2: pack_words(s1)},
                        {0: 0x1000}, {0x1010: pack_words([6] + [0] * 7)},
                        k={2: 1})
                want = a[:]; want[0] = 0x12
                self.assertEqual(m.xmm[1], pack_words(want))
                m = run(mod, MEMNEG, {1: pack_words(a), 2: pack_words(s1)},
                        {0: 0x1000}, {0x0FF0: pack_words([2] + [0] * 7)},
                        k={2: 1})
                want = a[:]; want[0] = 0x06
                self.assertEqual(m.xmm[1], pack_words(want))
                m = run(mod, SIB, {1: pack_words(a), 2: pack_words(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 0x80})
                want = a[:]; want[7] = pm[7]
                self.assertEqual(m.xmm[1], pack_words(want))
                m = run(mod, ALIAS1, {1: pack_words(a), 3: pack_words(s2)},
                        k={2: 0x81})
                want = a[:]; want[0] = 0x5555; want[7] = 0x1088
                self.assertEqual(m.xmm[1], pack_words(want))
                m = run(mod, ALIAS2, {1: pack_words(a), 2: pack_words(s1)},
                        k={2: 0x81})
                want = a[:]; want[0] = 0x3333; want[7] = 0xFF78
                self.assertEqual(m.xmm[1], pack_words(want))


if __name__ == "__main__":
    unittest.main()
