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
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    for index, value in (k or {}).items():
        machine.k[index] = value
    machine.step(dec(mod, raw))
    return machine


# vshufps xmm1{k3}, xmm2, xmm3, 0x1b / vshufpd xmm1{k5}, xmm2, xmm3, 2
CASES = {"vshufps_masked": ([0x62, 0xF1, 0x6C, 0x0B, 0xC6, 0xCB, 0x1B],
                            2 | (0x1B << 8) | (3 << 16)),
         "vshufpd_masked": ([0x62, 0xF1, 0xED, 0x0D, 0xC6, 0xCB, 0x02],
                            2 | (2 << 8) | (5 << 16))}


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, (raw, cc) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 3)))
                    self.assertEqual(row.cc, cc)
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x6C, 0x09, 0xC6, 0x48, 0x01, 0xE4])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vshufps_masked", "m", 16,
                                  2 | (0xE4 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0xED, 0x8F, 0xC6, 0x48, 0xFF, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vshufpd_masked", "m", -16,
                                  2 | (1 << 8) | (7 << 16) | (1 << 19)))
                for raw in ([0x62, 0xF1, 0x6C, 0x08, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x6C, 0x2B, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x6C, 0x4B, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x6C, 0x1B, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x6C, 0x03, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xF1, 0xEC, 0x0D, 0xC6, 0xCB, 0x02],
                            [0x62, 0xF2, 0x6C, 0x0B, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xE1, 0x6C, 0x0B, 0xC6, 0xCB, 0x1B],
                            [0x62, 0xB1, 0x6C, 0x0B, 0xC6, 0xCB, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            ps = {1: pack(32, [100, 101, 102, 103]),
                  2: pack(32, [10, 11, 12, 13]),
                  3: pack(32, [20, 21, 22, 23])}
            with self.subTest(mod=mod.__name__, op="ps-merge"):
                m = run(mod, CASES["vshufps_masked"][0], ps, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(32, [100, 12, 102, 20]))
                m = run(mod, CASES["vshufps_masked"][0], ps, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack(32, [13, 12, 21, 20]))
                m = run(mod, CASES["vshufps_masked"][0], ps, k={3: 0})
                self.assertEqual(m.xmm[1], ps[1])
            with self.subTest(mod=mod.__name__, op="ps-zero"):
                m = run(mod, [0x62, 0xF1, 0x6C, 0x8B, 0xC6, 0xCB, 0x1B],
                        ps, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(32, [0, 12, 0, 20]))
                m = run(mod, [0x62, 0xF1, 0x6C, 0x8B, 0xC6, 0xCB, 0x1B],
                        ps, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            pd = {1: pack(64, [900, 901]),
                  2: pack(64, [100, 101]),
                  3: pack(64, [200, 201])}
            with self.subTest(mod=mod.__name__, op="pd-merge-zero"):
                m = run(mod, CASES["vshufpd_masked"][0], pd, k={5: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [900, 201]))
                m = run(mod, [0x62, 0xF1, 0xED, 0x8D, 0xC6, 0xCB, 0x02],
                        pd, k={5: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0, 201]))
                m = run(mod, [0x62, 0xF1, 0xED, 0x0D, 0xC6, 0xCB, 0xFF],
                        pd, k={5: 0x3})
                self.assertEqual(m.xmm[1], pack(64, [101, 201]))
            with self.subTest(mod=mod.__name__, op="mem-ps"):
                m = run(mod, [0x62, 0xF1, 0x6C, 0x09, 0xC6, 0x48, 0x01, 0xE4],
                        {1: ps[1], 2: ps[2]}, {0: 0x1000},
                        {0x1010: ps[3]}, k={1: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [10, 101, 22, 103]))
            with self.subTest(mod=mod.__name__, op="mem-pd-zero"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x8F, 0xC6, 0x48, 0xFF, 0x01],
                        {1: pd[1], 2: pd[2]}, {0: 0x1000},
                        {0x0FF0: pd[3]}, k={7: 0x1})
                self.assertEqual(m.xmm[1], pack(64, [101, 0]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x74, 0x0B, 0xC6, 0xCB, 0x1B],
                        {1: ps[2], 3: ps[3]}, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(32, [10, 12, 12, 20]))

if __name__ == "__main__":
    unittest.main()
