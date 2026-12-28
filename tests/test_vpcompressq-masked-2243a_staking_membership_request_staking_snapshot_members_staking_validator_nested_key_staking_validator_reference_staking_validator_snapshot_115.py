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

# vpcompressq xmm1{k2}, xmm2 (merging / zeroing); dest is r/m
def base(z=0):
    return [0x62, 0xF2, 0xFD, 0x8A if z else 0x0A, 0x8B, 0xD1]


HIGH = [0x62, 0x52, 0xFD, 0x0F, 0x8B, 0xD1]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF2, 0xFD, 0x0A, 0x8B, 0x08]  # [rax]{k2}, xmm1
MEM_Z = [0x62, 0xF2, 0xFD, 0x8A, 0x8B, 0x08]  # z + mem dest: #UD
MEM16 = [0x62, 0xF2, 0xFD, 0x0A, 0x8B, 0x48, 0x02]  # [rax+16]
MEMNEG = [0x62, 0xF2, 0xFD, 0x0A, 0x8B, 0x48, 0xFE]  # [rax-16]
SIB = [0x62, 0xB2, 0xFD, 0x0B, 0x8B, 0x0C, 0x01]  # [rcx+r8]{k3}, xmm1
ALIAS = [0x62, 0xF2, 0xFD, 0x0A, 0x8B, 0xD2]  # xmm2{k2}, xmm2
ALIAS_Z = [0x62, 0xF2, 0xFD, 0x8A, 0x8B, 0xD2]
OLD = [0x1111111111111111, 0x2222222222222222]
A = 0xAAAAAAAAAAAAAAAA
B = 0xBBBBBBBBBBBBBBBB
SENT = [0x5555555555555555, 0x6666666666666666]


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFFFFFFFFFF) << (64 * lane)
    return result


SRC = pack_qwords([A, B])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpcompressq", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 1), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.a, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), ("x", 1), 3 << 12))
                # unmasked, z without mask, z with
                # memory dest, EVEX.b register/memory,
                # L'L, V'=0, vvvv, W=0 (vpcompressd),
                # pp none/F3/F2, m-mmmm 00/0F/0F3A,
                # opcode 89/8A/88, dest17/src18,
                # reserved P0, legacy/REX
                for raw in ([0x62, 0xF2, 0xFD, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x88, 0x8B, 0xD1],
                            MEM_Z,
                            [0x62, 0xF2, 0xFD, 0x1A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x8B, 0x08],
                            [0x62, 0xF2, 0xFD, 0x2A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x4A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x6A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x02, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFC, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x89, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x8A, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x88, 0xD1],
                            [0x62, 0xB2, 0xFD, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xE2, 0xFD, 0x0A, 0x8B, 0xD1],
                            [0x62, 0xF6, 0xFD, 0x0A, 0x8B, 0xD1],
                            [0x66, 0x62, 0xF2, 0xFD, 0x0A, 0x8B, 0xD1],
                            [0x48, 0x62, 0xF2, 0xFD, 0x0A, 0x8B, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source qwords A/B;
        # selected lanes pack low, register
        # tail keeps old dest qword merging
        # or zero zeroing; memory dest gets
        # only the packed qwords.
        old = pack_qwords(OLD)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x3, [A, B]),
                        (base(z=1), 0x3, [A, B]),
                        (base(), 0, OLD),
                        (base(z=1), 0, [0, 0]),
                        (base(), 0x1, [A, OLD[1]]),
                        (base(z=1), 0x1, [A, 0]),
                        (base(), 0x2, [B, OLD[1]]),
                        (base(z=1), 0x2, [B, 0]),
                        # mask bits above lane 1 ignored
                        (base(), 0x4, OLD),
                        (base(z=1), 0x4, [0, 0]),
                        (base(), 0x7, [A, B]),
                        (base(), 0xFFFF, [A, B])):
                    m = run(mod, raw, {1: old, 2: SRC}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                    self.assertEqual(m.xmm[2], SRC)
                m = run(mod, HIGH, {9: old, 10: SRC}, k={7: 0x2})
                self.assertEqual(m.xmm[9], pack_qwords([B, OLD[1]]))
                # memory destination: only packed
                # qwords written, rest unchanged
                for mask, want in ((0x3, [A, B]),
                                   (0, SENT),
                                   (0x1, [A, SENT[1]]),
                                   (0x2, [B, SENT[1]]),
                                   (0x4, SENT)):
                    m = run(mod, MEM, {1: SRC}, {0: 0x1000},
                            {0x1000: pack_qwords(SENT)}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     pack_qwords(want), mask)
                    self.assertEqual(m.xmm[1], SRC)
                m = run(mod, MEM16, {1: SRC}, {0: 0x1000},
                        {0x1000: pack_qwords(SENT),
                         0x1010: pack_qwords(SENT)}, k={2: 0x1})
                self.assertEqual(m.memory.read(0x1010, 16),
                                 pack_qwords([A, SENT[1]]))
                self.assertEqual(m.memory.read(0x1000, 16),
                                 pack_qwords(SENT))
                m = run(mod, SIB, {1: SRC}, {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords(SENT)}, k={3: 0x2})
                self.assertEqual(m.memory.read(0x1010, 16),
                                 pack_qwords([B, SENT[1]]))
                # alias dest = source (native)
                m = run(mod, ALIAS, {2: SRC}, k={2: 0x2})
                self.assertEqual(m.xmm[2], pack_qwords([B, B]))
                m = run(mod, ALIAS, {2: SRC}, k={2: 0x1})
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, ALIAS, {2: SRC}, k={2: 0})
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, ALIAS_Z, {2: SRC}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_qwords([A, 0]))


if __name__ == "__main__":
    unittest.main()
