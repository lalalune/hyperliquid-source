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


# vprorq xmm1{k2}, xmm3, 4 (merging / zeroing)
def base(z=0, imm=4):
    return [0x62, 0xF1, 0xF5, 0x8A if z else 0x0A, 0x72, 0xC3, imm]


HIGH = [0x62, 0xD1, 0xB5, 0x0F, 0x72, 0xC3, 63]  # xmm9{k7}, xmm11, 63
MEM = [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0x00, 4]  # xmm1{k2}, [rax], 4
MEM16 = [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0x40, 0x01, 4]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0x40, 0xFF, 4]  # [rax-16]
SIB = [0x62, 0xB1, 0xF5, 0x0B, 0x72, 0x04, 0x01, 4]  # xmm1{k3}, [rcx+r8], 4
ALIAS = [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0xC1, 4]  # xmm1{k2}, xmm1, 4


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFFFFFFFFFF) << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vprorq", ("x", 1), ("x", 3), 4 | 2 << 12, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 4 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 63 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 4 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 8))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 4 | 3 << 12))
                # unmasked, z without mask,
                # EVEX.b register/memory, L'L,
                # V'=0 (dest xmm17), W=0
                # vprord, pp none/F3/F2, U=0,
                # m-mmmm 00/0F38/0F3A, ModRM
                # reg 1/2/4, src19, reserved
                # P0 bit, legacy prefix or REX
                for raw in ([0x62, 0xF1, 0xF5, 0x08, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF5, 0x88, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF5, 0x1A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF5, 0x1A, 0x72, 0x00, 4],
                            [0x62, 0xF1, 0xF5, 0x2A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF5, 0x4A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF5, 0x6A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF5, 0x02, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0x75, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF4, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF6, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF7, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF1, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF0, 0xF5, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF3, 0xF5, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0xCB, 4],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0xD3, 4],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0xE3, 4],
                            [0x62, 0xB1, 0xF5, 0x0A, 0x72, 0xC3, 4],
                            [0x62, 0xF5, 0xF5, 0x0A, 0x72, 0xC3, 4],
                            [0x66, 0x62, 0xF1, 0xF5, 0x0A, 0x72, 0xC3, 4],
                            [0x48, 0x62, 0xF1, 0xF5, 0x0A, 0x72, 0xC3, 4]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old OLD, source
        # SRC, imm8=4 rotates each qword
        # right by 4 giving ROT.
        old = [0xA0000002A0000001, 0xA0000004A0000003]
        src = [0x123456789ABCDEF0, 0x8000000000000001]
        rot = [0x0123456789ABCDEF, 0x1800000000000000]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 4,
                             0xFFFF, 0xFFFFFFFC):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_qwords(old),
                                 3: pack_qwords(src)},
                                k={2: mask})
                        want = [rot[lane] if (mask >> lane) & 1
                                else (0 if z else old[lane])
                                for lane in range(2)]
                        self.assertEqual(m.xmm[1],
                                         pack_qwords(want),
                                         (mask, z))
                # imm8 counts, masked by 63
                for imm, want in (
                        (0, src),
                        (1, [0x091A2B3C4D5E6F78,
                             0xC000000000000000]),
                        (63, [0x2468ACF13579BDE0,
                              0x0000000000000003]),
                        (64, src),
                        (255, [0x2468ACF13579BDE0,
                               0x0000000000000003])):
                    m = run(mod, base(imm=imm),
                            {1: pack_qwords(old),
                             3: pack_qwords(src)},
                            k={2: 3})
                    self.assertEqual(m.xmm[1],
                                     pack_qwords(want), imm)
                m = run(mod, HIGH,
                        {9: pack_qwords(old),
                         11: pack_qwords(src)},
                        k={7: 0x5555})
                self.assertEqual(m.xmm[9], pack_qwords(
                    [0x2468ACF13579BDE0, old[1]]))
                # memory source, disp8 x16,
                # SIB index (native vectors)
                m = run(mod, MEM, {1: pack_qwords(old)},
                        {0: 0x1000},
                        {0x1000: pack_qwords(src)},
                        k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords(rot))
                m = run(mod, MEM16, {1: pack_qwords(old)},
                        {0: 0x1000},
                        {0x1010: pack_qwords(
                            [0x2222222222222222] * 2)},
                        k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0x2222222222222222] * 2))
                m = run(mod, MEMNEG, {1: pack_qwords(old)},
                        {0: 0x1000},
                        {0x0FF0: pack_qwords(
                            [0x1111111111111111] * 2)},
                        k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0x1111111111111111] * 2))
                m = run(mod, SIB, {1: pack_qwords(old)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords(
                            [0x2222222222222222] * 2)},
                        k={3: 3})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0x2222222222222222] * 2))
                # destination aliases source
                m = run(mod, ALIAS,
                        {1: pack_qwords(old)}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0x1A0000002A000000,
                     0x3A0000004A000000]))


if __name__ == "__main__":
    unittest.main()
