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


# vptestmq k1{k2}, xmm2, xmm3
BASE = [0x62, 0xF2, 0xED, 0x0A, 0x27, 0xCB]
HIGH = [0x62, 0xD2, 0xAD, 0x0E, 0x27, 0xFB]  # k7{k6}, xmm10, xmm11
K0 = [0x62, 0xF2, 0xED, 0x0A, 0x27, 0xC3]  # k0{k2}, xmm2, xmm3
ALIAS = [0x62, 0xF2, 0xED, 0x09, 0x27, 0xCB]  # k1{k1}, xmm2, xmm3
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x27, 0x08]  # k1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x0A, 0x27, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0xED, 0x0A, 0x27, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0xED, 0x0B, 0x27, 0x0C, 0x01]  # k1{k3}, xmm2, [rcx+r8]
S1 = 0x1111111111111111F0F0F0F0F0F0F0F0
S2A = 0x1111111111111111FFFFFFFFFFFFFFFF
S2B = 0x11111111111111110F0F0F0F0F0F0F0F


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vptestmq", ("k", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11), 10 | 6 << 12))
                row = dec(mod, K0)
                self.assertEqual(row.a, ("k", 0))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in ([0x62, 0xF2, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x8A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x27, 0x08],
                            [0x62, 0xF2, 0xED, 0x2A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x26, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x28, 0xCB],
                            [0x62, 0x72, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF6, 0xED, 0x0A, 0x27, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x27, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x27, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1 qwords f0f0..f0 / 1111..11.
        # S2A AND is nonzero in both lanes, so the result
        # is mask & 3; S2B AND is zero in lane 0 and
        # nonzero in lane 1, so mask 3 gives 2.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, want in ((0, 0), (1, 1), (2, 2), (3, 3),
                                   (4, 0), (7, 3), (0xFFFFFFFF, 3)):
                    m = run(mod, BASE, {2: S1, 3: S2A}, k={2: mask})
                    self.assertEqual(m.k[1], want, mask)
                for mask, want in ((0, 0), (1, 0), (2, 2), (3, 2),
                                   (4, 0), (7, 2), (0xFFFFFFFF, 2)):
                    m = run(mod, BASE, {2: S1, 3: S2B}, k={2: mask})
                    self.assertEqual(m.k[1], want, mask)
                m = run(mod, HIGH, {10: S1, 11: S2A}, k={6: 2})
                self.assertEqual(m.k[7], 2)
                m = run(mod, K0, {2: S1, 3: S2A}, k={2: 3})
                self.assertEqual(m.k[0], 3)
                for mask in (0, 1, 2, 3):
                    m = run(mod, ALIAS, {2: S1, 3: S2A}, k={1: mask})
                    self.assertEqual(m.k[1], mask, mask)
                m = run(mod, MEM, {2: S1}, {0: 0x1000},
                        {0x1000: S2A}, k={2: 3})
                self.assertEqual(m.k[1], 3)
                m = run(mod, MEM16, {2: S1}, {0: 0x1000},
                        {0x1010: 0x11111111111111110000000000000000},
                        k={2: 3})
                self.assertEqual(m.k[1], 2)
                m = run(mod, MEMNEG, {2: S1}, {0: 0x1000},
                        {0x0FF0: 0xF0F0F0F0F0F0F0F0}, k={2: 3})
                self.assertEqual(m.k[1], 1)
                m = run(mod, SIB, {2: S1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x11111111111111110000000000000000},
                        k={3: 3})
                self.assertEqual(m.k[1], 2)


if __name__ == "__main__":
    unittest.main()
