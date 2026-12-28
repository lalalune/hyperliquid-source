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


# vpsubusw xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6D, 0x8A if z else 0x0A, 0xD9, 0xCB]


W1 = [0x62, 0xF1, 0xED, 0x0A, 0xD9, 0xCB]  # EVEX.W ignored (native)
HIGH = [0x62, 0x51, 0x2D, 0x0F, 0xD9, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0xD9, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6D, 0x8A, 0xD9, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0xD9, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0x75, 0x0A, 0xD9, 0xCB]  # xmm1{k2}, xmm1, xmm3


def wrd(*lanes):
    return sum(v << (16 * i) for i, v in enumerate(lanes))


SRC1 = wrd(0x0000, 0x0001, 0x1234, 0x7FFF,
           0x8000, 0xFFFF, 0x00FF, 0x5555)
SRC2 = wrd(0x0001, 0x0000, 0x1111, 0x8000,
           0x7FFF, 0x0002, 0x00FF, 0xAAAA)
OLD = wrd(*[0xA000 + 0x111 * i for i in range(8)])
# unsigned saturating src1-src2: lanes 0,3,7 saturate to 0
DIFF = wrd(0x0000, 0x0001, 0x0123, 0x0000,
           0x0001, 0xFFFD, 0x0000, 0x0000)


def masked(mask, z=0):
    return wrd(*[(DIFF >> (16 * i)) & 0xFFFF if (mask >> i) & 1
                 else (0 if z else 0xA000 + 0x111 * i)
                 for i in range(8)])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpsubusw", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, W1)
                self.assertEqual((row.op, row.cc), ("vpsubusw", 2 | 2 << 12))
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
                # unmasked, z without mask, EVEX.b reg/mem,
                # L'L 01/10/11, V'=0, pp none/F3/F2, U=0,
                # m-mmmm 00/0F38/0F3A, reserved P0,
                # opcode D8/DD, dest/src2 xmm17/19,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xD9, 0x08],
                            [0x62, 0xF1, 0x6D, 0x2A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x02, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xD8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xDD, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0A, 0xD9, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0A, 0xD9, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x0A, 0xD9, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x0A, 0xD9, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1 0000 0001 1234 7fff
        # 8000 ffff 00ff 5555, src2 0001 0000 1111
        # 8000 7fff 0002 00ff aaaa, old a000+a111*i;
        # saturating diffs 0000 0001 0123 0000 0001
        # fffd 0000 0000 (lanes 0,3,7 saturate).
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 0x55, 0xAA, 0xFF, 0xFFFF, 0x100, 0x0F):
                    m = run(mod, base(), {1: OLD, 2: SRC1, 3: SRC2}, k={2: mask})
                    self.assertEqual(m.xmm[1], masked(mask), hex(mask))
                    m = run(mod, base(z=1), {1: OLD, 2: SRC1, 3: SRC2}, k={2: mask})
                    self.assertEqual(m.xmm[1], masked(mask, z=1), hex(mask))
                m = run(mod, W1, {1: OLD, 2: SRC1, 3: SRC2}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], DIFF)
                m = run(mod, HIGH, {9: OLD, 10: SRC1, 11: SRC2}, k={7: 0x55})
                self.assertEqual(m.xmm[9], masked(0x55))
                m = run(mod, MEM, {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x1000: SRC2}, k={2: 0x55})
                self.assertEqual(m.xmm[1], masked(0x55))
                m = run(mod, MEM16, {1: OLD, 2: SRC1}, {0: 0x1000},
                        {0x1000: OLD, 0x1010: SRC2}, k={2: 0xAA})
                self.assertEqual(m.xmm[1], masked(0xAA, z=1))
                m = run(mod, ALIAS, {1: SRC1, 3: SRC2}, k={2: 0x55})
                self.assertEqual(m.xmm[1], wrd(
                    *[((DIFF >> (16 * i)) & 0xFFFF if (0x55 >> i) & 1
                       else (SRC1 >> (16 * i)) & 0xFFFF)
                      for i in range(8)]))


if __name__ == "__main__":
    unittest.main()
