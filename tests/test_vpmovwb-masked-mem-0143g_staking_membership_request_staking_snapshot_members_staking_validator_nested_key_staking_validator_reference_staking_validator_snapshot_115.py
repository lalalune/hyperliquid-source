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


# vpmovwb qword ptr [rax]{k2}, xmm3 (masked store)
BASE = [0x62, 0xF2, 0x7E, 0x0A, 0x30, 0x18]
MEM8 = [0x62, 0xF2, 0x7E, 0x0A, 0x30, 0x58, 0x01]  # [rax+8]
HIGH = [0x62, 0x72, 0x7E, 0x0F, 0x30, 0x18]  # [rax]{k7}, xmm11
SIB = [0x62, 0xB2, 0x7E, 0x0B, 0x30, 0x0C, 0x01]  # [rcx+r8]{k3}, xmm1


def pack(lanes, bits):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


SRC = pack([0x1201, 0x3480, 0x567F, 0x78FF,
            0x9A00, 0xBC5A, 0xDEA5, 0xF03C], 16)
OLD = pack([0xA0 + i for i in range(16)], 8)
FULL = pack([0x01, 0x80, 0x7F, 0xFF, 0x00, 0x5A, 0xA5, 0x3C]
            + [0xA8 + i for i in range(8)], 8)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.size, row.width),
                    ("vpmovwb", ("m", 0, None, 1, 0, False),
                     ("x", 3), 2 << 12, 6, 8))
                row = dec(mod, MEM8)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, None, 1, 8, False), 7))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False),
                                  ("x", 11), 7 << 12))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False),
                                  ("x", 1), 3 << 12))
                # unmasked, z with mem dest, z
                # without mask, register dest
                # merging/zeroing, EVEX.b, L'L
                # 01/10/11, V'=0, vvvv other
                # than 1111, W=1, pp=66/F2/none,
                # U=0, m-mmmm 00/0F/0F3A,
                # opcodes 2F/31, src xmm17,
                # reserved P0 bit, legacy
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x8A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x88, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x30, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x8A, 0x30, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x1A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x2A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x4A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x6A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x02, 0x30, 0x18],
                            [0x62, 0xF2, 0x76, 0x0A, 0x30, 0x18],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7A, 0x0A, 0x30, 0x18],
                            [0x62, 0xF0, 0x7E, 0x0A, 0x30, 0x18],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x30, 0x18],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x30, 0x18],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x2F, 0x18],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x31, 0x18],
                            [0x62, 0xE2, 0x7E, 0x0A, 0x30, 0x08],
                            [0x62, 0xF6, 0x7E, 0x0A, 0x30, 0x18],
                            [0x66, 0x62, 0xF2, 0x7E, 0x0A, 0x30, 0x18],
                            [0x48, 0x62, 0xF2, 0x7E, 0x0A, 0x30, 0x18]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source words
        # 1201/3480/567f/78ff/9a00/bc5a/
        # dea5/f03c truncate to bytes
        # 01/80/7f/ff/00/5a/a5/3c, old
        # memory bytes a0..a7 (a8..af
        # guard bytes past the m64).
        cases = (
            (0xFF, FULL), (0x00, OLD),
            (0x55, pack([0x01, 0xA1, 0x7F, 0xA3, 0x00, 0xA5,
                         0xA5, 0xA7] + [0xA8 + i for i in range(8)], 8)),
            (0xAA, pack([0xA0, 0x80, 0xA2, 0xFF, 0xA4, 0x5A,
                         0xA6, 0x3C] + [0xA8 + i for i in range(8)], 8)),
            (0x0F, pack([0x01, 0x80, 0x7F, 0xFF, 0xA4, 0xA5,
                         0xA6, 0xA7] + [0xA8 + i for i in range(8)], 8)),
            (0xF0, pack([0xA0, 0xA1, 0xA2, 0xA3, 0x00, 0x5A,
                         0xA5, 0x3C] + [0xA8 + i for i in range(8)], 8)),
            (0x100, OLD), (0x1FF, FULL), (0xFFFF, FULL))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, want in cases:
                    m = run(mod, BASE, {3: SRC}, regs={0: 0x1000},
                            mem={0x1000: OLD}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16), want)
                    self.assertEqual(m.xmm[3], SRC)
                m = run(mod, MEM8, {3: SRC}, regs={0: 0x1000},
                        mem={0x1008: OLD}, k={2: 0xFF})
                self.assertEqual(m.memory.read(0x1008, 16), FULL)
                m = run(mod, HIGH, {11: SRC}, regs={0: 0x1000},
                        mem={0x1000: OLD}, k={7: 0x55})
                self.assertEqual(m.memory.read(0x1000, 16), cases[2][1])
                m = run(mod, SIB, {1: SRC}, regs={1: 0x1000, 8: 8},
                        mem={0x1008: OLD}, k={3: 0xAA})
                self.assertEqual(m.memory.read(0x1008, 16), cases[3][1])


if __name__ == "__main__":
    unittest.main()
