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
    machine.k = [0xFF] * 8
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


# valignq xmm1{k2}, xmm2, xmm3, imm8 (merging / zeroing)
def base(z=0, imm=1):
    return [0x62, 0xF3, 0xED, 0x8A if z else 0x0A, 0x03, 0xCB, imm]


HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x03, 0xCB, 0x03]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF3, 0xED, 0x0A, 0x03, 0x08, 0x02]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF3, 0xED, 0x8A, 0x03, 0x48, 0x01, 0x04]  # {z} [rax+16]
SIB = [0x62, 0xB3, 0xED, 0x0B, 0x03, 0x0C, 0x01, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF3, 0xED, 0x0A, 0x03, 0xD3, 0x01]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF3, 0xED, 0x8A, 0x03, 0xD3, 0x01]
ALIAS2 = [0x62, 0xF3, 0xED, 0x0A, 0x03, 0xDB, 0x01]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF3, 0xED, 0x8A, 0x03, 0xDB, 0x01]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("valignq", ("x", 1), ("x", 3), 2 | 1 << 4 | 2 << 12, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 4 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 3 << 4 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 4 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 4 << 4 | 2 << 12 | 1 << 15, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 1 << 4 | 3 << 12))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=0 valignd, m-mmmm
                # 00/0F38/0F, opcode 02, dest/src2 xmm17/19,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x88, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x1A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x2A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x4A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x6A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x02, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF0, 0xED, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF2, 0xED, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF1, 0xED, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x0A, 0x02, 0xCB, 0x01],
                            [0x62, 0xE3, 0xED, 0x0A, 0x03, 0xCB, 0x01],
                            [0x62, 0xB3, 0xED, 0x0A, 0x03, 0xCB, 0x01],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x03, 0xCB, 0x01],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x03, 0xCB, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old qwords aaaa/bbbb,
        # src1 (vvvv) 1111/2222, src2 (r/m)
        # 3333/4444 (each repeated). Only imm8
        # bit 0 matters: even imm8 copies src2,
        # odd gives [src2 high, src1 low].
        # Writemask per qword lane.
        a = 0xAAAAAAAAAAAAAAAA
        b = 0xBBBBBBBBBBBBBBBB
        q1 = 0x1111111111111111
        q2 = 0x2222222222222222
        q3 = 0x3333333333333333
        q4 = 0x4444444444444444
        s1 = pack_qwords([q1, q2])
        s2 = pack_qwords([q3, q4])
        old = pack_qwords([a, b])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(imm=0), 3, [q3, q4]),
                        (base(imm=1), 3, [q4, q1]),
                        (base(imm=2), 3, [q3, q4]),
                        (base(imm=3), 3, [q4, q1]),
                        (base(imm=4), 3, [q3, q4]),
                        (base(imm=5), 3, [q4, q1]),
                        (base(imm=255), 3, [q4, q1]),
                        (base(z=1, imm=1), 3, [q4, q1]),
                        (base(), 0, [a, b]),
                        (base(z=1), 0, [0, 0]),
                        (base(), 1, [q4, b]),
                        (base(z=1), 1, [q4, 0]),
                        (base(), 2, [a, q1]),
                        (base(z=1), 2, [0, q1]),
                        # mask bits above lane 1 ignored
                        (base(), 4, [a, b]),
                        (base(z=1), 4, [0, 0]),
                        (base(), 0xFF, [q4, q1]),
                        (base(), 0x100, [a, b])):
                    m = run(mod, raw, {1: old, 2: s1, 3: s2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 10: s1, 11: s2}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_qwords([a, q1]))
                m = run(mod, MEM, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: s2}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords([q3, q4]))
                m = run(mod, MEM16, {1: old, 2: s1}, {0: 0x1000},
                        {0x1000: 0, 0x1010: s2}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords([q3, q4]))
                m = run(mod, SIB, {1: old, 2: s1}, {1: 0x1000, 8: 0},
                        {0x1000: s2}, k={3: 3})
                self.assertEqual(m.xmm[1], pack_qwords([q4, q1]))
                # alias dest = first source (native)
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 1})
                self.assertEqual(m.xmm[2], pack_qwords([q4, q2]))
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 2})
                self.assertEqual(m.xmm[2], pack_qwords([q1, q1]))
                m = run(mod, ALIAS1_Z, {2: s1, 3: s2}, k={2: 1})
                self.assertEqual(m.xmm[2], pack_qwords([q4, 0]))
                # alias dest = second source (native)
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 2})
                self.assertEqual(m.xmm[3], pack_qwords([q3, q1]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 3})
                self.assertEqual(m.xmm[3], pack_qwords([q4, q1]))
                m = run(mod, ALIAS2_Z, {2: s1, 3: s2}, k={2: 2})
                self.assertEqual(m.xmm[3], pack_qwords([0, q1]))



if __name__ == "__main__":
    unittest.main()
