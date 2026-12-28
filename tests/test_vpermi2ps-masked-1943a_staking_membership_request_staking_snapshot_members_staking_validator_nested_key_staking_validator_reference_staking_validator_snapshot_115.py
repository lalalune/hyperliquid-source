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


# vpermi2ps xmm1{k2}, xmm2, xmm3 (merging / zeroing);
# xmm1 is destination and index, xmm2 first table,
# xmm3 second table
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x77, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x77, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x77, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x8A, 0x77, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x77, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0x6D, 0x0A, 0x77, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF2, 0x6D, 0x8A, 0x77, 0xD3]
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x77, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF2, 0x6D, 0x8A, 0x77, 0xDB]


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpermi2ps", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # V'=0, pp none/F3/F2, W=1 (vpermi2pd),
                # m-mmmm 00/0F/0F3A, opcode 76/74,
                # dest/table2 xmm17/19, reserved P0
                # bit, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x77, 0x08],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x74, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x77, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x77, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: index/old-dest dwords with
        # junk high bits (only low 3 bits select,
        # 0-3 first table, 4-7 second), first table
        # 0xa0000000..3, second 0xb0000000..3.
        # Mask set permutes, clear keeps old merging
        # or zeroes zeroing; mask bits above lane 3
        # are ignored (0x10 acts as 0, 0x1f as 0xf).
        idx = pack_dwords([0x80000007, 0xffffff00, 0x12345676, 0x80000001])
        t1 = pack_dwords([0xa0000000, 0xa0000001, 0xa0000002, 0xa0000003])
        t2 = pack_dwords([0xb0000000, 0xb0000001, 0xb0000002, 0xb0000003])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x0, [0x80000007, 0xffffff00, 0x12345676, 0x80000001]),
                        (base(z=1), 0x0, [0x0, 0x0, 0x0, 0x0]),
                        (base(), 0xf, [0xb0000003, 0xa0000000, 0xb0000002, 0xa0000001]),
                        (base(z=1), 0xf, [0xb0000003, 0xa0000000, 0xb0000002, 0xa0000001]),
                        (base(), 0x5, [0xb0000003, 0xffffff00, 0xb0000002, 0x80000001]),
                        (base(z=1), 0x5, [0xb0000003, 0x0, 0xb0000002, 0x0]),
                        (base(), 0xa, [0x80000007, 0xa0000000, 0x12345676, 0xa0000001]),
                        (base(z=1), 0xa, [0x0, 0xa0000000, 0x0, 0xa0000001]),
                        (base(), 0x3, [0xb0000003, 0xa0000000, 0x12345676, 0x80000001]),
                        (base(z=1), 0x3, [0xb0000003, 0xa0000000, 0x0, 0x0]),
                        (base(), 0xc, [0x80000007, 0xffffff00, 0xb0000002, 0xa0000001]),
                        (base(z=1), 0xc, [0x0, 0x0, 0xb0000002, 0xa0000001]),
                        (base(), 0x9, [0xb0000003, 0xffffff00, 0x12345676, 0xa0000001]),
                        (base(z=1), 0x9, [0xb0000003, 0x0, 0x0, 0xa0000001]),
                        (base(), 0x6, [0x80000007, 0xa0000000, 0xb0000002, 0x80000001]),
                        (base(z=1), 0x6, [0x0, 0xa0000000, 0xb0000002, 0x0]),
                        (base(), 0x10, [0x80000007, 0xffffff00, 0x12345676, 0x80000001]),
                        (base(z=1), 0x10, [0x0, 0x0, 0x0, 0x0]),
                        (base(), 0x1f, [0xb0000003, 0xa0000000, 0xb0000002, 0xa0000001]),
                        (base(z=1), 0x1f, [0xb0000003, 0xa0000000, 0xb0000002, 0xa0000001]),
                        ):
                    m = run(mod, raw, {1: idx, 2: t1, 3: t2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_dwords(want), (raw, mask))
                m = run(mod, HIGH, {9: idx, 10: t1, 11: t2}, k={7: 0x5})
                self.assertEqual(m.xmm[9], pack_dwords([0xb0000003, 0xffffff00, 0xb0000002, 0x80000001]))
                m = run(mod, MEM, {1: idx, 2: t1}, {0: 0x1000},
                        {0x1000: t2}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords([0xb0000003, 0xffffff00, 0xb0000002, 0x80000001]))
                m = run(mod, MEM16, {1: idx, 2: t1}, {0: 0x1000},
                        {0x1000: 0, 0x1010: t2}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords([0xb0000003, 0x0, 0xb0000002, 0x0]))
                # alias dest/index = first table
                # (native): index dwords live in xmm2,
                # clear lanes keep them merging
                m = run(mod, ALIAS1, {2: idx, 3: t2}, k={2: 0x5})
                self.assertEqual(m.xmm[2], pack_dwords([0xb0000003, 0xffffff00, 0xb0000002, 0x80000001]))
                m = run(mod, ALIAS1, {2: idx, 3: t2}, k={2: 0xF})
                self.assertEqual(m.xmm[2], pack_dwords([0xb0000003, 0x80000007, 0xb0000002, 0xffffff00]))
                m = run(mod, ALIAS1_Z, {2: idx, 3: t2}, k={2: 0x5})
                self.assertEqual(m.xmm[2], pack_dwords([0xb0000003, 0x0, 0xb0000002, 0x0]))
                # alias dest/index = second table
                # (native): index dwords live in xmm3
                m = run(mod, ALIAS2, {2: t1, 3: idx}, k={2: 0x5})
                self.assertEqual(m.xmm[3], pack_dwords([0x80000001, 0xffffff00, 0x12345676, 0x80000001]))
                m = run(mod, ALIAS2, {2: t1, 3: idx}, k={2: 0xF})
                self.assertEqual(m.xmm[3], pack_dwords([0x80000001, 0xa0000000, 0x12345676, 0xa0000001]))
                m = run(mod, ALIAS2_Z, {2: t1, 3: idx}, k={2: 0x5})
                self.assertEqual(m.xmm[3], pack_dwords([0x80000001, 0x0, 0x12345676, 0x0]))


if __name__ == "__main__":
    unittest.main()
