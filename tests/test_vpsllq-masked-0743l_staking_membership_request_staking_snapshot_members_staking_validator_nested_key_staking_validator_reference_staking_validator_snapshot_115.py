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


# vpsllq xmm1{k2}, xmm3, 5 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xF5, 0x8A if z else 0x0A, 0x73, 0xF3, 0x05]


HIGH = [0x62, 0xD1, 0xB5, 0x0F, 0x73, 0xF3, 0x3F]  # xmm9{k7}, xmm11, 63
HIGH_Z = [0x62, 0xD1, 0xB5, 0x8F, 0x73, 0xF3, 0x3F]
MEM = [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0x30, 0x05]  # xmm1{k2}, [rax], 5
MEM16 = [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0x70, 0x01, 0x05]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0x70, 0xFF, 0x05]  # [rax-16]
SIB = [0x62, 0xB1, 0xF5, 0x0B, 0x73, 0x34, 0x01, 0x05]  # xmm1{k3}, [rcx+r8], 5
ALIAS = [0x62, 0xF1, 0xE5, 0x0A, 0x73, 0xF3, 0x05]  # xmm3{k2}, xmm3, 5
W0 = [0x62, 0xF1, 0x75, 0x0A, 0x73, 0xF3, 0x05]  # EVEX.W=0, native #UD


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
                                 ("vpsllq", ("x", 1), ("x", 3), 5 | 2 << 8, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 5 | 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 63 | 7 << 8))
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
                # W=0, unmasked, z without mask,
                # EVEX.b register/memory, L'L,
                # V'=0 (dest xmm17), pp
                # none/F3/F2, U=0, m-mmmm
                # 00/0F38/0F3A, ModRM reg /0,/1,/2,/3,/4,/5,/7,
                # src27, reserved P0
                # bit, legacy prefix or REX
                for raw in (W0,
                            [0x62, 0xF1, 0xF5, 0x08, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x88, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x1A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x1A, 0x73, 0x30, 0x05],
                            [0x62, 0xF1, 0xF5, 0x2A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x4A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x6A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x02, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF4, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF6, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF7, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF1, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF0, 0xF5, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF3, 0xF5, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xC3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xD3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xCB, 0x05],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xDB, 0x05],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xE3, 0x05],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xEB, 0x05],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xFB, 0x05],
                            [0x62, 0x91, 0xF5, 0x0A, 0x73, 0xF3, 0x05],
                            [0x62, 0xF5, 0xF5, 0x0A, 0x73, 0xF3, 0x05],
                            [0x66, 0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xF3, 0x05],
                            [0x48, 0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xF3, 0x05]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, source
        # S, S << 5 per qword = P; a set mask lane
        # gets P, a clear lane merges A or
        # zeroes.
        a = [0xA000000000000001, 0xA000000000000002]
        s = [0x123456789ABCDEF0, 0x8000000000000001]
        p = [0x468ACF13579BDE00, 0x0000000000000020]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 0x3, 0x01, 0x02, 0x04,
                             0x05, 0x0A, 0x10, 0x1F,
                             0xFFFFFFFF):
                    for raw, clear in ((base(), a), (base(z=1), [0] * 2)):
                        want = [p[i] if (mask >> i) & 1 else clear[i]
                                for i in range(2)]
                        m = run(mod, raw,
                                {1: pack_qwords(a), 3: pack_qwords(s)},
                                k={2: mask})
                        self.assertEqual(m.xmm[1], pack_qwords(want),
                                         (raw, mask))
                # count is the full imm8, not
                # masked: imm 0 identity,
                # imm 64/255 give zero (native)
                for imm, want in ((0, s), (64, [0, 0]),
                                  (255, [0, 0])):
                    raw = [0x62, 0xF1, 0xF5, 0x0A, 0x73, 0xF3, imm]
                    m = run(mod, raw,
                            {1: pack_qwords(a), 3: pack_qwords(s)},
                            k={2: 0x3})
                    self.assertEqual(m.xmm[1], pack_qwords(want), imm)
                hp = [0, 0x8000000000000000]
                m = run(mod, HIGH,
                        {9: pack_qwords(a), 11: pack_qwords(s)},
                        k={7: 0x3})
                self.assertEqual(m.xmm[9], pack_qwords(hp))
                m = run(mod, HIGH_Z,
                        {9: pack_qwords(a), 11: pack_qwords(s)},
                        k={7: 0x01})
                self.assertEqual(m.xmm[9], pack_qwords([hp[0], 0]))
                # memory source, disp8 x16, SIB
                # index (native vectors)
                m = run(mod, MEM, {1: pack_qwords(a)},
                        {0: 0x1000}, {0x1000: pack_qwords(s)}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(p))
                m = run(mod, MEM16, {1: pack_qwords(a)},
                        {0: 0x1000},
                        {0x1010: pack_qwords([0x2222222222222222] * 2)},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack_qwords([0x4444444444444440] * 2))
                m = run(mod, MEMNEG, {1: pack_qwords(a)},
                        {0: 0x1000},
                        {0x0FF0: pack_qwords([0x1111111111111111] * 2)},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack_qwords([0x2222222222222220] * 2))
                m = run(mod, SIB, {1: pack_qwords(a)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords([0x2222222222222222] * 2)},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack_qwords([0x4444444444444440] * 2))
                # alias dest = source (native):
                # source snapshot read before write
                m = run(mod, ALIAS,
                        {3: pack_qwords(s)}, k={2: 0x3})
                self.assertEqual(m.xmm[3], pack_qwords(p))


if __name__ == "__main__":
    unittest.main()
