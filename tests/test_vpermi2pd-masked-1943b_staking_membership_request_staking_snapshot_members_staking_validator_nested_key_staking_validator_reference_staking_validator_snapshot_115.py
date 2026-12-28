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


# vpermi2pd xmm1{k2}, xmm2, xmm3 (merging / zeroing);
# xmm1 is destination and index source, xmm2 first
# table, xmm3 second table
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x8A if z else 0x0A, 0x77, 0xCB]


HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x77, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x77, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x8A, 0x77, 0x48, 0x01]  # {z} [rax+16]
BCAST = [0x62, 0xF2, 0xED, 0x1A, 0x77, 0x08]  # EVEX.b mem broadcast
SIB = [0x62, 0xB2, 0xED, 0x0B, 0x77, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0xED, 0x0A, 0x77, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF2, 0xED, 0x8A, 0x77, 0xD3]
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x77, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF2, 0xED, 0x8A, 0x77, 0xDB]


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
                                 ("vpermi2pd", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b
                # register and broadcast memory, L'L,
                # V'=0, pp none/F3/F2, W=0
                # (vpermi2ps), m-mmmm 00/0F/0F3A,
                # opcode 74/75 (vpermi2w)/76
                # (vpermi2q)/7F (vpermt2pd),
                # dest/table2 xmm17/19, legacy prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x77, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x77, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x77, 0xCB],
                            BCAST,
                            [0x62, 0xF2, 0xED, 0x2A, 0x77, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x77, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x77, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x77, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x74, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x76, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x7F, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x77, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x77, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x77, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x77, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest/index qwords
        # with junk bits 63:2 (only low 2 bits
        # select, bit 1 picks the table), first
        # table a0../a1.., second table c0../c1...
        # Mask set permutes, clear keeps old
        # dest/index qword merging or zeroes
        # zeroing; mask bits above bit 1 ignored.
        IDXA = [0xdeadbeefcafebab0, 0x123456789abcdef]
        IDXB = [0xfffffffffffffffd, 0x8000000000000002]
        t1 = pack_qwords([0xa0a0a0a0a0a0a0a0, 0xa1a1a1a1a1a1a1a1])
        t2 = pack_qwords([0xc0c0c0c0c0c0c0c0, 0xc1c1c1c1c1c1c1c1])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, idx, mask, want in (
                        (base(z=0), IDXA, 0x0, [0xdeadbeefcafebab0, 0x123456789abcdef]),
                        (base(z=1), IDXA, 0x0, [0x0, 0x0]),
                        (base(z=0), IDXA, 0x1, [0xa0a0a0a0a0a0a0a0, 0x123456789abcdef]),
                        (base(z=1), IDXA, 0x1, [0xa0a0a0a0a0a0a0a0, 0x0]),
                        (base(z=0), IDXA, 0x2, [0xdeadbeefcafebab0, 0xc1c1c1c1c1c1c1c1]),
                        (base(z=1), IDXA, 0x2, [0x0, 0xc1c1c1c1c1c1c1c1]),
                        (base(z=0), IDXA, 0x3, [0xa0a0a0a0a0a0a0a0, 0xc1c1c1c1c1c1c1c1]),
                        (base(z=1), IDXA, 0x3, [0xa0a0a0a0a0a0a0a0, 0xc1c1c1c1c1c1c1c1]),
                        (base(z=0), IDXA, 0xfffc, [0xdeadbeefcafebab0, 0x123456789abcdef]),
                        (base(z=1), IDXA, 0xfffc, [0x0, 0x0]),
                        (base(z=0), IDXA, 0xffff, [0xa0a0a0a0a0a0a0a0, 0xc1c1c1c1c1c1c1c1]),
                        (base(z=1), IDXA, 0xffff, [0xa0a0a0a0a0a0a0a0, 0xc1c1c1c1c1c1c1c1]),
                        (base(z=0), IDXB, 0x0, [0xfffffffffffffffd, 0x8000000000000002]),
                        (base(z=1), IDXB, 0x0, [0x0, 0x0]),
                        (base(z=0), IDXB, 0x1, [0xa1a1a1a1a1a1a1a1, 0x8000000000000002]),
                        (base(z=1), IDXB, 0x1, [0xa1a1a1a1a1a1a1a1, 0x0]),
                        (base(z=0), IDXB, 0x2, [0xfffffffffffffffd, 0xc0c0c0c0c0c0c0c0]),
                        (base(z=1), IDXB, 0x2, [0x0, 0xc0c0c0c0c0c0c0c0]),
                        (base(z=0), IDXB, 0x3, [0xa1a1a1a1a1a1a1a1, 0xc0c0c0c0c0c0c0c0]),
                        (base(z=1), IDXB, 0x3, [0xa1a1a1a1a1a1a1a1, 0xc0c0c0c0c0c0c0c0]),
                        (base(z=0), IDXB, 0xfffc, [0xfffffffffffffffd, 0x8000000000000002]),
                        (base(z=1), IDXB, 0xfffc, [0x0, 0x0]),
                        (base(z=0), IDXB, 0xffff, [0xa1a1a1a1a1a1a1a1, 0xc0c0c0c0c0c0c0c0]),
                        (base(z=1), IDXB, 0xffff, [0xa1a1a1a1a1a1a1a1, 0xc0c0c0c0c0c0c0c0]),
                        ):
                    m = run(mod, raw, {1: pack_qwords(idx), 2: t1, 3: t2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                m = run(mod, HIGH, {9: pack_qwords(IDXA), 10: t1, 11: t2}, k={7: 0x2})
                self.assertEqual(m.xmm[9], pack_qwords([0xdeadbeefcafebab0, 0xc1c1c1c1c1c1c1c1]))
                m = run(mod, MEM, {1: pack_qwords(IDXB), 2: t1}, {0: 0x1000},
                        {0x1000: t2}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_qwords([0xa1a1a1a1a1a1a1a1, 0x8000000000000002]))
                m = run(mod, MEM16, {1: pack_qwords(IDXA), 2: t1}, {0: 0x1000},
                        {0x1000: 0, 0x1010: t2}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([0x0, 0xc1c1c1c1c1c1c1c1]))
                # alias dest = first table (native):
                # index/table qwords read before
                # write, clear lanes keep old qwords
                # merging
                al1 = pack_qwords([0x3333333333333333, 0x4444444444444440])
                m = run(mod, ALIAS1, {2: al1, 3: t2}, k={2: 0x3})
                self.assertEqual(m.xmm[2], pack_qwords([0xc1c1c1c1c1c1c1c1, 0x3333333333333333]))
                m = run(mod, ALIAS1, {2: al1, 3: t2}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_qwords([0xc1c1c1c1c1c1c1c1, 0x4444444444444440]))
                m = run(mod, ALIAS1, {2: al1, 3: t2}, k={2: 0})
                self.assertEqual(m.xmm[2], al1)
                m = run(mod, ALIAS1_Z, {2: al1, 3: t2}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_qwords([0xc1c1c1c1c1c1c1c1, 0x0]))
                # alias dest = second table (native)
                al2 = pack_qwords([0x5555555555555551, 0x6666666666666662])
                m = run(mod, ALIAS2, {2: t1, 3: al2}, k={2: 0x3})
                self.assertEqual(m.xmm[3], pack_qwords([0xa1a1a1a1a1a1a1a1, 0x5555555555555551]))
                m = run(mod, ALIAS2, {2: t1, 3: al2}, k={2: 0x2})
                self.assertEqual(m.xmm[3], pack_qwords([0x5555555555555551, 0x5555555555555551]))
                m = run(mod, ALIAS2, {2: t1, 3: al2}, k={2: 0})
                self.assertEqual(m.xmm[3], al2)
                m = run(mod, ALIAS2_Z, {2: t1, 3: al2}, k={2: 0x2})
                self.assertEqual(m.xmm[3], pack_qwords([0x0, 0x5555555555555551]))


if __name__ == "__main__":
    unittest.main()
