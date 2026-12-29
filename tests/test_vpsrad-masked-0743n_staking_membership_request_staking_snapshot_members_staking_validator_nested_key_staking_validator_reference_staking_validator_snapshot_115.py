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


# vpsrad xmm1{k2}, xmm3, 5 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x75, 0x8A if z else 0x0A, 0x72, 0xE3, 0x05]


HIGH = [0x62, 0xD1, 0x35, 0x0F, 0x72, 0xE3, 0x1F]  # xmm9{k7}, xmm11, 31
HIGH_Z = [0x62, 0xD1, 0x35, 0x8F, 0x72, 0xE3, 0x1F]
MEM = [0x62, 0xF1, 0x75, 0x0A, 0x72, 0x20, 0x05]  # xmm1{k2}, [rax], 5
MEM16 = [0x62, 0xF1, 0x75, 0x0A, 0x72, 0x60, 0x01, 0x05]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0x75, 0x0A, 0x72, 0x60, 0xFF, 0x05]  # [rax-16]
SIB = [0x62, 0xB1, 0x75, 0x0B, 0x72, 0x24, 0x01, 0x05]  # xmm1{k3}, [rcx+r8], 5
ALIAS = [0x62, 0xF1, 0x65, 0x0A, 0x72, 0xE3, 0x05]  # xmm3{k2}, xmm3, 5
W1 = [0x62, 0xF1, 0xF5, 0x0A, 0x72, 0xE3, 0x05]  # EVEX.W=1, separate


def pack_dwords(values):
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
                                 ("vpsrad", ("x", 1), ("x", 3), 5 | 2 << 8, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 5 | 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 31 | 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 5 | 2 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 8))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 5 | 3 << 8))
                # W=1, unmasked, z without mask,
                # EVEX.b register/memory, L'L,
                # V'=0 (dest xmm17), pp
                # none/F3/F2, U=0, m-mmmm
                # 00/0F38/0F3A, ModRM reg /0,/1,/2,/6,
                # src27, reserved P0
                # bit, legacy prefix or REX
                for raw in (W1,
                            [0x62, 0xF1, 0x75, 0x08, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x75, 0x88, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x75, 0x1A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x75, 0x1A, 0x72, 0x20, 0x05],
                            [0x62, 0xF1, 0x75, 0x2A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x75, 0x4A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x75, 0x6A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x75, 0x02, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x74, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x76, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x77, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x71, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF0, 0x75, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF2, 0x75, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF3, 0x75, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF1, 0x75, 0x0A, 0x72, 0xC3, 0x05],
                            [0x62, 0xF1, 0x75, 0x0A, 0x72, 0xD3, 0x05],
                            [0x62, 0xF1, 0x75, 0x0A, 0x72, 0xCB, 0x05],
                            [0x62, 0xF1, 0x75, 0x0A, 0x72, 0xF3, 0x05],
                            [0x62, 0x91, 0x75, 0x0A, 0x72, 0xE3, 0x05],
                            [0x62, 0xF5, 0x75, 0x0A, 0x72, 0xE3, 0x05],
                            [0x66, 0x62, 0xF1, 0x75, 0x0A, 0x72, 0xE3, 0x05],
                            [0x48, 0x62, 0xF1, 0x75, 0x0A, 0x72, 0xE3, 0x05]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, source
        # S, sar32(S, 5) = P; a set mask lane
        # gets P, a clear lane merges A or
        # zeroes.
        a = [0xA0000001, 0xA0000002,
             0xA0000003, 0xA0000004]
        s = [0x12345678, 0x80000001,
             0xDEADBEEF, 0x00000001]
        p = [0x0091A2B3, 0xFC000000,
             0xFEF56DF7, 0x00000000]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 0xF, 0x01, 0x02, 0x08,
                             0x05, 0x0A, 0x10, 0x1F,
                             0xFFFFFFFF):
                    for raw, clear in ((base(), a), (base(z=1), [0] * 4)):
                        want = [p[i] if (mask >> i) & 1 else clear[i]
                                for i in range(4)]
                        m = run(mod, raw,
                                {1: pack_dwords(a), 3: pack_dwords(s)},
                                k={2: mask})
                        self.assertEqual(m.xmm[1], pack_dwords(want),
                                         (raw, mask))
                # full imm8 count: imm 0 identity,
                # imm 31/32/255 sign-fill (native;
                # count not masked to 5 bits)
                for imm, want in ((0, s),
                                  (31, [0, 0xFFFFFFFF,
                                        0xFFFFFFFF, 0]),
                                  (32, [0, 0xFFFFFFFF,
                                        0xFFFFFFFF, 0]),
                                  (255, [0, 0xFFFFFFFF,
                                         0xFFFFFFFF, 0])):
                    raw = [0x62, 0xF1, 0x75, 0x0A, 0x72, 0xE3, imm]
                    m = run(mod, raw,
                            {1: pack_dwords(a), 3: pack_dwords(s)},
                            k={2: 0xF})
                    self.assertEqual(m.xmm[1], pack_dwords(want), imm)
                hp = [0, 0xFFFFFFFF, 0xFFFFFFFF, 0]
                m = run(mod, HIGH,
                        {9: pack_dwords(a), 11: pack_dwords(s)},
                        k={7: 0xF})
                self.assertEqual(m.xmm[9], pack_dwords(hp))
                m = run(mod, HIGH_Z,
                        {9: pack_dwords(a), 11: pack_dwords(s)},
                        k={7: 0x05})
                self.assertEqual(m.xmm[9], pack_dwords(
                    [hp[i] if i % 2 == 0 else 0 for i in range(4)]))
                # memory source, disp8 x16, SIB
                # index (native vectors)
                m = run(mod, MEM, {1: pack_dwords(a)},
                        {0: 0x1000}, {0x1000: pack_dwords(s)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(p))
                m = run(mod, MEM16, {1: pack_dwords(a)},
                        {0: 0x1000},
                        {0x1010: pack_dwords([0x22222222] * 4)},
                        k={2: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords([0x01111111] * 4))
                m = run(mod, MEMNEG, {1: pack_dwords(a)},
                        {0: 0x1000},
                        {0x0FF0: pack_dwords([0x11111111] * 4)},
                        k={2: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords([0x00888888] * 4))
                m = run(mod, SIB, {1: pack_dwords(a)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_dwords([0x22222222] * 4)},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords([0x01111111] * 4))
                # alias dest = source (native):
                # source snapshot read before write
                m = run(mod, ALIAS,
                        {3: pack_dwords(s)}, k={2: 0xF})
                self.assertEqual(m.xmm[3], pack_dwords(p))


if __name__ == "__main__":
    unittest.main()
