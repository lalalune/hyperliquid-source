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


BASE = [0x62, 0xF2, 0x7E, 0x08, 0x38, 0xCA]  # vpmovm2d xmm1, k2
HIGH = [0x62, 0x72, 0x7E, 0x08, 0x38, 0xCF]  # vpmovm2d xmm9, k7
K0 = [0x62, 0xF2, 0x7E, 0x08, 0x38, 0xC0]  # vpmovm2d xmm0, k0
W1 = [0x62, 0xF2, 0xFE, 0x08, 0x38, 0xCA]  # EVEX.W=1 vpmovm2q, separate


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmovm2d", ("x", 1), ("k", 2), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("k", 7), 7))
                row = dec(mod, K0)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 0), ("k", 0), 0))
                # W=1, aaa, z, vvvv, V'=0, b,
                # L'L, pp 66/none/F2, U=0,
                # m-mmmm 00/0F/0F3A, opcode
                # 39/37, dest17, B/X extension,
                # reserved P0, memory r/m,
                # legacy prefix or REX
                for raw in (W1,
                            [0x62, 0xF2, 0x7E, 0x0A, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x38, 0xCA],
                            [0x62, 0xF2, 0x6E, 0x08, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x28, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x68, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7A, 0x08, 0x38, 0xCA],
                            [0x62, 0xF0, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x37, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xD2, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xF6, 0x7E, 0x08, 0x38, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x38, 0x08],
                            [0x62, 0xF2, 0x7E, 0x08, 0x38, 0x48, 0x01],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x38, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x38, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old destination A is
        # overwritten; dword lane i is all-ones
        # when source k bit i is set, else 0.
        a = [0xA0000001, 0xA0000002,
             0xA0000003, 0xA0000004]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for kval in (0, 1, 5, 10, 15, 16, 255,
                             0xFFFFFFFF):
                    want = [0xFFFFFFFF if (kval >> i) & 1 else 0
                            for i in range(4)]
                    m = run(mod, BASE, {1: pack_dwords(a)},
                            k={2: kval})
                    self.assertEqual(m.xmm[1], pack_dwords(want),
                                     kval)
                m = run(mod, HIGH, {9: pack_dwords(a)},
                        k={7: 5})
                self.assertEqual(m.xmm[9], pack_dwords(
                    [0xFFFFFFFF, 0, 0xFFFFFFFF, 0]))
                m = run(mod, K0, {0: pack_dwords(a)},
                        k={0: 10})
                self.assertEqual(m.xmm[0], pack_dwords(
                    [0, 0xFFFFFFFF, 0, 0xFFFFFFFF]))


if __name__ == "__main__":
    unittest.main()
