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


# vpmovq2m k1, xmm3
def base():
    return [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCB]


HIGH = [0x62, 0xD2, 0xFE, 0x08, 0x39, 0xFB]  # k7, xmm11
SRC11 = [0x62, 0xD2, 0xFE, 0x08, 0x39, 0xCB]  # k1, xmm11
K0 = [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xC3]  # k0, xmm3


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
                                 ("vpmovq2m", ("k", 1), ("x", 3), 0, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("k", 7), ("x", 11)))
                row = dec(mod, SRC11)
                self.assertEqual((row.a, row.b), (("k", 1), ("x", 11)))
                row = dec(mod, K0)
                self.assertEqual((row.a, row.b), (("k", 0), ("x", 3)))
                # W=0 vpmovd2m, ymm/zmm/LL11,
                # aaa!=0, z=1, vvvv!=1111,
                # V'=0, EVEX.b, pp none/66/F2,
                # U=0, m-mmmm 00/0F/0F3A,
                # opcode 29/38, k-dest R/R',
                # src19, memory forms,
                # reserved P0, legacy/REX
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x28, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x48, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x68, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x09, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x88, 0x39, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0x86, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x00, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x18, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFA, 0x08, 0x39, 0xCB],
                            [0x62, 0xF0, 0xFE, 0x08, 0x39, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x08, 0x39, 0xCB],
                            [0x62, 0xF3, 0xFE, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x08, 0x38, 0xCB],
                            [0x62, 0x72, 0xFE, 0x08, 0x39, 0xCB],
                            [0x62, 0xE2, 0xFE, 0x08, 0x39, 0xCB],
                            [0x62, 0xB2, 0xFE, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x08, 0x39, 0x08],
                            [0x62, 0xF2, 0xFE, 0x18, 0x39, 0x08],
                            [0x62, 0xF2, 0xFE, 0x08, 0x39, 0x48, 0x01],
                            [0x62, 0xB2, 0xFE, 0x08, 0x39, 0x0C, 0x01],
                            [0x62, 0xF6, 0xFE, 0x08, 0x39, 0xCB],
                            [0x66, 0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCB],
                            [0x48, 0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: bit i = MSB of
        # qword lane i; old k 0xffff,
        # upper bits zeroed.
        cases = [([0x7FFFFFFFFFFFFFFF, 0], 0),
                 ([0x8000000000000000, 0x7FFFFFFFFFFFFFFF], 1),
                 ([1, 0xFFFFFFFFFFFFFFFF], 2),
                 ([0xFFFFFFFFFFFFFFFF, 0x8000000000000000], 3),
                 ([0x8000000080000000, 0x8000000080000000], 3)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for qwords, want in cases:
                    m = run(mod, base(), {3: pack_qwords(qwords)},
                            k={1: 0xFFFF})
                    self.assertEqual(m.k[1], want, qwords)
                m = run(mod, HIGH, {11: pack_qwords(cases[2][0])},
                        k={7: 0xFFFF})
                self.assertEqual(m.k[7], 2)
                m = run(mod, SRC11, {11: pack_qwords(cases[1][0])},
                        k={1: 0xFFFF})
                self.assertEqual(m.k[1], 1)
                m = run(mod, K0, {3: pack_qwords(cases[3][0])},
                        k={0: 0xFFFF})
                self.assertEqual(m.k[0], 3)


if __name__ == "__main__":
    unittest.main()
