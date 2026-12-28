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



# vmovdqu64 store xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFE, 0x8A if z else 0x0A, 0x7F, 0xD1]


HIGH = [0x62, 0x51, 0xFE, 0x0F, 0x7F, 0xD1]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x10]  # [rax]{k2}, xmm2
MEM16 = [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x50, 0x01]  # [rax+16]{k2}
MEMNEG = [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x50, 0xFF]  # [rax-16]{k2}
SIB = [0x62, 0xB1, 0xFE, 0x0B, 0x7F, 0x14, 0x01]  # [rcx+r8]{k3}, xmm2
ALIAS = [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0xD2]  # xmm2{k2}, xmm2
ALIAS_Z = [0x62, 0xF1, 0xFE, 0x8A, 0x7F, 0xD2]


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
                                 ("vmovdqu64", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 2), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.a, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                for raw in ([0x62, 0xF1, 0xFE, 0x08, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x88, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x8A, 0x7F, 0x10],
                            [0x62, 0xF1, 0xFE, 0x1A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x1A, 0x7F, 0x10],
                            [0x62, 0xF1, 0xFE, 0x2A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x4A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x6A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x02, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xF6, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF0, 0xFE, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF3, 0xFE, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x6F, 0xD1],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x7E, 0xD1],
                            [0x62, 0x91, 0xFE, 0x0A, 0x7F, 0xD1],
                            [0x62, 0x61, 0xFE, 0x0A, 0x7F, 0xD1],
                            [0x62, 0xF5, 0xFE, 0x0A, 0x7F, 0xD1],
                            [0x66, 0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0xD1],
                            [0x48, 0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        srcq = [0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB]
        src = pack_qwords(srcq)
        oldq = [0x1111111111111111, 0x2222222222222222]
        old = pack_qwords(oldq)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x3, srcq),
                        (base(z=1), 0x3, srcq),
                        (base(), 0, oldq),
                        (base(z=1), 0, [0, 0]),
                        (base(), 0x1, [srcq[0], oldq[1]]),
                        (base(z=1), 0x1, [srcq[0], 0]),
                        (base(), 0x2, [oldq[0], srcq[1]]),
                        (base(z=1), 0x2, [0, srcq[1]]),
                        (base(), 0x4, oldq),
                        (base(z=1), 0x4, [0, 0]),
                        (base(), 0x7, srcq),
                        (base(), 0xFFFF, srcq)):
                    m = run(mod, raw, {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                    self.assertEqual(m.xmm[2], src)
                m = run(mod, HIGH, {9: old, 10: src}, k={7: 0x1})
                self.assertEqual(m.xmm[9], pack_qwords([srcq[0], oldq[1]]))
                tail = [0x3333333333333333, 0x4444444444444444]
                for raw, mask, want in (
                        (MEM, 0, oldq + tail),
                        (MEM, 0x1, [srcq[0], oldq[1]] + tail),
                        (MEM, 0x2, [oldq[0], srcq[1]] + tail),
                        (MEM, 0x3, srcq + tail)):
                    m = run(mod, raw, {2: src}, {0: 0x1000},
                            {0x1000: pack_qwords(oldq), 0x1010: pack_qwords(tail)}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 32),
                                     pack_qwords(want), (raw, mask))
                m = run(mod, MEM16, {2: src}, {0: 0x1000},
                        {0x1000: pack_qwords(oldq), 0x1010: pack_qwords(tail)}, k={2: 0x1})
                self.assertEqual(m.memory.read(0x1000, 16), pack_qwords(oldq))
                self.assertEqual(m.memory.read(0x1010, 16),
                                 pack_qwords([srcq[0], tail[1]]))
                m = run(mod, SIB, {2: src}, {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords(oldq), 0x1020: pack_qwords(tail)}, k={3: 0x3})
                self.assertEqual(m.memory.read(0x1010, 32),
                                 pack_qwords(srcq + tail))
                m = run(mod, ALIAS, {2: src}, k={2: 0x1})
                self.assertEqual(m.xmm[2], src)
                m = run(mod, ALIAS, {2: src}, k={2: 0})
                self.assertEqual(m.xmm[2], src)
                m = run(mod, ALIAS_Z, {2: src}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_qwords([srcq[0], 0]))



if __name__ == "__main__":
    unittest.main()
