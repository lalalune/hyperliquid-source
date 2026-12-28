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



# vpcmpq k1{k2}, xmm2, xmm3, predicate
def base(pred=1):
    return [0x62, 0xF3, 0xED, 0x0A, 0x1F, 0xCB, pred]


HIGH = [0x62, 0xD3, 0xB5, 0x09, 0x1F, 0xFB, 0x06]
ALIAS = [0x62, 0xF3, 0xED, 0x0A, 0x1F, 0xD3, 0x00]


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
                                 ("vpcmpq", ("k", 1), ("x", 3), 2 | 2 << 4 | 1 << 7, 7, 16))
                row = dec(mod, base(9))
                self.assertEqual(row.cc, 2 | 2 << 4 | 1 << 7)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11), 9 | 1 << 4 | 6 << 7))
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xED, 0x8A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xED, 0x1A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xED, 0x0A, 0x1F, 0x08, 4],
                            [0x62, 0xF3, 0xED, 0x1A, 0x1F, 0x08, 4],
                            [0x62, 0xF3, 0xED, 0x0A, 0x1F, 0x48, 0x01, 4],
                            [0x62, 0xF3, 0xED, 0x2A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xED, 0x4A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xED, 0x6A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xF5, 0x02, 0x1F, 0xCB, 1],
                            [0x62, 0xB3, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF0, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF1, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF2, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0x73, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xE3, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF7, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x62, 0xF3, 0xED, 0x0A, 0x1E, 0xCB, 1],
                            [0x62, 0xF3, 0xED, 0x0A, 0x3F, 0xCB, 1],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x1F, 0xCB, 1],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x1F, 0xCB, 1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        a = pack_qwords([0, -1])
        b = pack_qwords([0, 0])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, wants in (
                        (0x0, [0, 0, 0, 0, 0, 0, 0, 0]),
                        (0x1, [1, 0, 1, 0, 0, 1, 0, 1]),
                        (0x2, [0, 2, 2, 0, 2, 0, 0, 2]),
                        (0x3, [1, 2, 3, 0, 2, 1, 0, 3])):
                    for pred, want in enumerate(wants):
                        m = run(mod, base(pred), {2: a, 3: b}, k={2: mask})
                        self.assertEqual(m.k[1], want, (mask, pred))
                m = run(mod, base(7), {2: a, 3: b}, k={2: 0xFFFF})
                self.assertEqual(m.k[1], 3)
                m = run(mod, base(9), {2: a, 3: b}, k={2: 0x3})
                self.assertEqual(m.k[1], 2)
                a2 = pack_qwords([-9223372036854775808, 9223372036854775807])
                b2 = pack_qwords([9223372036854775807, -9223372036854775808])
                for pred, want in enumerate([0, 1, 1, 0, 3, 2, 2, 3]):
                    m = run(mod, base(pred), {2: a2, 3: b2}, k={2: 0x3})
                    self.assertEqual(m.k[1], want, ("minmax", pred))
                m = run(mod, HIGH, {9: a, 11: b}, k={1: 0x5})
                self.assertEqual(m.k[7], 0)
                m = run(mod, ALIAS, {2: a, 3: b}, k={2: 0x3})
                self.assertEqual(m.k[2], 1)


if __name__ == "__main__":
    unittest.main()
