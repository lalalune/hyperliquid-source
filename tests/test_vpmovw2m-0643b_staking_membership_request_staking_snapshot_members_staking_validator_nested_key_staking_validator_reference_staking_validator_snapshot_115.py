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


# vpmovw2m k1, xmm2
def base():
    return [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCA]


K0 = [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xC2]  # k0, xmm2
HIGH = [0x62, 0xD2, 0xFE, 0x08, 0x29, 0xFB]  # k7, xmm11
ONES = [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCB]  # k1, xmm3
ZERO = [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCC]  # k1, xmm4
W0 = [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA]  # EVEX.W=0, separate


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFF) << (16 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmovw2m", ("k", 1), ("x", 2), 0, 6, 16))
                row = dec(mod, K0)
                self.assertEqual((row.a, row.b), (("k", 0), ("x", 2)))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("k", 7), ("x", 11)))
                # W=0 vpmovb2m, aaa=2, z=1,
                # vvvv!=1111, V'=0, b=1,
                # L'L 01/10/11, pp=66/00/F2,
                # U=0, m-mmmm 00/0F/0F3A,
                # reserved P0, k-dest R/R',
                # memory source, opcode 28,
                # source xmm19, legacy prefix
                # or REX before EVEX
                for raw in (W0,
                            [0x62, 0xF2, 0xFE, 0x0A, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x88, 0x29, 0xCA],
                            [0x62, 0xF2, 0xEE, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x00, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x18, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x28, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x48, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x68, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFF, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFA, 0x08, 0x29, 0xCA],
                            [0x62, 0xF0, 0xFE, 0x08, 0x29, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x08, 0x29, 0xCA],
                            [0x62, 0xF3, 0xFE, 0x08, 0x29, 0xCA],
                            [0x62, 0xF6, 0xFE, 0x08, 0x29, 0xCA],
                            [0x62, 0x72, 0xFE, 0x08, 0x29, 0xCA],
                            [0x62, 0xE2, 0xFE, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x08, 0x29, 0x08],
                            [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xCA],
                            [0x62, 0xB2, 0xFE, 0x08, 0x29, 0xCB],
                            [0x66, 0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCA],
                            [0x48, 0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vector: word lanes
        # 8001/7fff/ffff/0000/8000/1234
        # /ff00/00ff (hex, low to high)
        # have MSBs 1,0,1,0,1,0,1,0,
        # so k = 0b01010101 = 0x55 with
        # upper bits zeroed (old 0xffff).
        words = [0x8001, 0x7FFF, 0xFFFF, 0x0000,
                 0x8000, 0x1234, 0xFF00, 0x00FF]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, base(),
                        {2: pack_words(words)},
                        k={1: 0xFFFF})
                self.assertEqual(m.k[1], 0x55)
                m = run(mod, K0,
                        {2: pack_words(words)},
                        k={0: 0xFFFF})
                self.assertEqual(m.k[0], 0x55)
                m = run(mod, HIGH,
                        {11: pack_words(words)},
                        k={7: 0xFFFF})
                self.assertEqual(m.k[7], 0x55)
                m = run(mod, ONES,
                        {3: pack_words([0xFFFF] * 8)},
                        k={1: 0xFFFF})
                self.assertEqual(m.k[1], 0xFF)
                m = run(mod, ZERO,
                        {4: pack_words([0x7FFF] * 8)},
                        k={1: 0xFFFF})
                self.assertEqual(m.k[1], 0x00)


if __name__ == "__main__":
    unittest.main()
