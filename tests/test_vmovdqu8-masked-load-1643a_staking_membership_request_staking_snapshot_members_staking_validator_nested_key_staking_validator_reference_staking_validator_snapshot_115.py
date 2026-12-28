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


# vmovdqu8 xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x7F, 0x8A if z else 0x0A, 0x6F, 0xCB]


HIGH = [0x62, 0x51, 0x7F, 0x0F, 0x6F, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0x7F, 0x0A, 0x6F, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0x7F, 0x8A, 0x6F, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x7F, 0x0B, 0x6F, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0x7F, 0x0A, 0x6F, 0xC9]  # xmm1{k2}, xmm1
SRC = int.from_bytes(bytes(0x10 + i for i in range(16)), "little")
OLD = int.from_bytes(bytes(0xA0 + i for i in range(16)), "little")


def want(mask, z=0):
    return int.from_bytes(bytes(
        (0x10 + i) if mask >> i & 1 else (0 if z else 0xA0 + i)
        for i in range(16)), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovdqu8", ("x", 1), ("x", 3),
                                  2 << 8, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  2 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  2 << 8 | 1 << 11, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 8))
                # unmasked, z without mask, EVEX.b, L'L
                # 01/10/11, V'=0, pp none/66/F3, W=1,
                # vvvv != 1111, m-mmmm 00/0F38/0F3A,
                # store opcode, dest/src xmm17,
                # legacy prefix/REX before EVEX
                for raw in ([0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x88, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x1A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x2A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x4A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x6A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x02, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x77, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF0, 0x7F, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF3, 0x7F, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x7F, 0x18],
                            [0x62, 0xE1, 0x7F, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xB1, 0x7F, 0x0A, 0x6F, 0xC9],
                            [0x66, 0x62, 0xF1, 0x7F, 0x0A, 0x6F, 0xCB],
                            [0x48, 0x62, 0xF1, 0x7F, 0x0A, 0x6F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, z in [(0xFFFF, 0), (0xFFFF, 1), (0x00FF, 0),
                                (0x00FF, 1), (0xFF00, 0), (0xFF00, 1),
                                (0, 0), (0, 1), (0xAAAA, 0), (0xAAAA, 1),
                                (0x0001, 0), (0x8000, 1)]:
                    m = run(mod, base(z), {3: SRC, 1: OLD}, k={2: mask})
                    self.assertEqual(m.xmm[1], want(mask, z), (mask, z))
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 0x00FF})
                self.assertEqual(m.xmm[9], want(0x00FF))
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: SRC}, k={2: 0xFF00})
                self.assertEqual(m.xmm[1], want(0xFF00))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: OLD, 0x1010: SRC}, k={2: 0x00FF})
                self.assertEqual(m.xmm[1], want(0x00FF, 1))
                m = run(mod, SIB, {1: OLD}, {1: 0x1000, 8: 0},
                        {0x1000: SRC}, k={3: 0xAAAA})
                self.assertEqual(m.xmm[1], want(0xAAAA))
                m = run(mod, ALIAS, {1: OLD}, k={2: 0x00FF})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
