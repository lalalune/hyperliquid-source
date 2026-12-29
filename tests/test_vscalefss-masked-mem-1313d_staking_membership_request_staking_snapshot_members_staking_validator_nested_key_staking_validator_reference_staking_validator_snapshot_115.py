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


# vscalefss xmm1{k2}, xmm2, [rax] (mem32 scale source)
def enc(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x2D, 0x08]
SS = enc()
SS_Z16 = [0x62, 0xF2, 0x6D, 0x8A, 0x2D, 0x48, 0x04]   # [rax+16] disp8=4 x4
SSNEG = [0x62, 0xF2, 0x6D, 0x0A, 0x2D, 0x48, 0xFC]   # [rax-16]
SS_SIB = [0x62, 0x32, 0x2D, 0x0F, 0x2D, 0x0C, 0x01]  # xmm9{k7}, xmm10, [rcx+r8]
SS_LL1 = [0x62, 0xF2, 0x6D, 0x2A, 0x2D, 0x08]
SS_LL2 = [0x62, 0xF2, 0x6D, 0x4A, 0x2D, 0x08]
SS_ALIAS = [0x62, 0xF2, 0x75, 0x0A, 0x2D, 0x08]  # xmm1{k2}, xmm1, [rax]

SRC1 = 0xAAAAAAAAAAAAAAAA2222222240400000  # low lane 3.0
DEST = 0xDDDDDDDDDDDDDDDD111111110D15EA5E
WANT = 0xAAAAAAAAAAAAAAAA2222222241400000  # 3.0 scaled by 2**2 = 12.0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SS)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vscalefss", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 2 << 12, 6, 4))
                self.assertEqual(dec(mod, enc(z=1)).cc, 2 | 2 << 12 | 1 << 15)
                self.assertEqual(dec(mod, SS_LL1).op, "vscalefss")
                self.assertEqual(dec(mod, SS_LL2).op, "vscalefss")
                row = dec(mod, SS_Z16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                self.assertEqual(dec(mod, SSNEG).b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SS_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False),
                                  10 | 7 << 12))
                for raw in ([0x62, 0xF2, 0x6D, 0x0A, 0x2D, 0xCB],   # register src2
                            [0x62, 0xF2, 0x6D, 0x08, 0x2D, 0x08],   # unmasked
                            [0x62, 0xF2, 0x6D, 0x88, 0x2D, 0x08],   # z, no mask
                            [0x62, 0xF2, 0x6D, 0x6A, 0x2D, 0x08],   # L'L=11
                            [0x62, 0xF2, 0x6D, 0x1A, 0x2D, 0x08],   # EVEX.b mem
                            [0x62, 0xF2, 0x6C, 0x0A, 0x2D, 0x08],   # pp=00
                            [0x62, 0xF2, 0x6E, 0x0A, 0x2D, 0x08],   # pp=F3
                            [0x62, 0xF2, 0x6F, 0x0A, 0x2D, 0x08],   # pp=F2
                            [0x62, 0xF2, 0x69, 0x0A, 0x2D, 0x08],   # EVEX.U=0
                            [0x62, 0xF2, 0xED, 0x0A, 0x2D, 0x08],   # W=1 vscalefsd
                            [0x62, 0xF1, 0x6D, 0x0A, 0x2D, 0x08],   # m-mmmm=0F
                            [0x62, 0xF3, 0x6D, 0x0A, 0x2D, 0x08],   # m-mmmm=0F3A
                            [0x62, 0xF0, 0x6D, 0x0A, 0x2D, 0x08],   # m-mmmm=00
                            [0x62, 0xF6, 0x6D, 0x0A, 0x2D, 0x08],   # reserved P0
                            [0x62, 0xF2, 0x6D, 0x0A, 0x2C, 0x08],   # opcode 2C
                            [0x62, 0xF2, 0x6D, 0x0A, 0x2E, 0x08],   # opcode 2E
                            [0x62, 0xE2, 0x6D, 0x0A, 0x2D, 0x08],   # dest xmm17
                            [0x62, 0xF2, 0x6D, 0x02, 0x2D, 0x08],   # src1 above xmm15
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x2D, 0x08],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x2D, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for z in (0, 1):
                        m = run(mod, enc(z), {1: DEST, 2: SRC1}, {0: 0x1000},
                                {0x1000: 0x40000000}, k={2: mask})
                        if mask & 1:
                            want = WANT
                        elif z:
                            want = SRC1 & ~0xFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E
                        self.assertEqual(m.xmm[1], want, (mask, z))
                # SNaN src1 masked off is not quieted.
                m = run(mod, enc(), {1: DEST, 2: (SRC1 & ~0xFFFFFFFF) | 0x7F801234},
                        {0: 0x1000}, {0x1000: 0x40000000}, k={2: 0})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E)
                # Zero src1 with +inf scale masked off, zeroing.
                m = run(mod, enc(z=1), {1: DEST, 2: SRC1 & ~0xFFFFFFFF},
                        {0: 0x1000}, {0x1000: 0x7F800000}, k={2: 0})
                self.assertEqual(m.xmm[1], SRC1 & ~0xFFFFFFFF)
                m = run(mod, SS_Z16, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0x40000000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT)
                m = run(mod, SSNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0xBF666666}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x3FC00000)
                m = run(mod, SS_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x40000000}, k={7: 1})
                self.assertEqual(m.xmm[9], WANT)
                m = run(mod, SS_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0x40000000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT)
                # Native vectors: (src1 low, mem32 scale, low lane).
                for a, b, lane in ((1077936128, 1073741824, 1094713344),
                                   (1077936128, 3211159142, 1069547520),
                                   (1065353216, 2147483649, 1056964608),
                                   (1065353216, 1, 1065353216),
                                   (1077936128, 3217031168, 1061158912),
                                   (2139095039, 1065353216, 2139095040),
                                   (1077936128, 3272998912, 2),
                                   (3, 1073741824, 12),
                                   (0, 2139095040, 4290772992),
                                   (2139095040, 4286578688, 4290772992),
                                   (3225419776, 2139095040, 4286578688),
                                   (3225419776, 4286578688, 2147483648),
                                   (2139099700, 1073741824, 2143294004),
                                   (1077936128, 4286583348, 4290777652),
                                   (2143294004, 2139099700, 2143294004),
                                   (2147483648, 4286578688, 2147483648),
                                   (2147483648, 2139095040, 4290772992),
                                   (1065353216, 1123942400, 2130706432),
                                   (1065353216, 1124073472, 2139095040),
                                   (1077936128, 3273064448, 1),
                                   (1069547520, 3270508544, 62914560),
                                   (1065353216, 2147483648, 1065353216),
                                   (3212836864, 3204448256, 3204448256),
                                   (8388608, 3212836864, 4194304),
                                   (2143289344, 1073741824, 2143289344),
                                   (1077936128, 2143311480, 2143311480),
                                   (4286578688, 1073741824, 4286578688),
                                   (1, 3212836864, 0),):
                    m = run(mod, enc(), {1: DEST, 2: (SRC1 & ~0xFFFFFFFF) | a},
                            {0: 0x1000}, {0x1000: b}, k={2: 1})
                    self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | lane,
                                     (hex(a), hex(b)))


if __name__ == "__main__":
    unittest.main()
