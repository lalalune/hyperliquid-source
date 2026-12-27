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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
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
    machine.step(dec(mod, raw))
    return machine


# vpermilps xmm1, xmm2, 0x1b / vpermilpd xmm1, xmm2, 0x01 (aaa=0)
CASES = {"vpermilps": [0x62, 0xF3, 0x7D, 0x08, 0x04, 0xCA, 0x1B],
         "vpermilpd": [0x62, 0xF3, 0xFD, 0x08, 0x05, 0xCA, 0x01]}


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 2)))
                    self.assertEqual(row.cc, raw[-1])
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x7D, 0x08, 0x04, 0x48, 0x01, 0xE4])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermilps", "m", 16, 0xE4))
                row = dec(mod, [0x62, 0xF3, 0xFD, 0x08, 0x05, 0x48, 0xFF, 0x02])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermilpd", "m", -16, 0x02))
                for raw in ([0x62, 0xF3, 0x7D, 0x09, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x88, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x28, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x18, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x6D, 0x08, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7C, 0x08, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF2, 0x7D, 0x08, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0xFD, 0x08, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x08, 0x05, 0xCA, 0x01],
                            [0x62, 0xE3, 0x7D, 0x08, 0x04, 0xCA, 0x1B],
                            [0x62, 0xB3, 0x7D, 0x08, 0x04, 0xCA, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermilps"):
                m = run(mod, CASES["vpermilps"],
                        {2: pack(32, [10, 11, 12, 13])})
                self.assertEqual(m.xmm[1], pack(32, [13, 12, 11, 10]))
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x04, 0xCA, 0xE4],
                        {2: pack(32, [10, 11, 12, 13])})
                self.assertEqual(m.xmm[1], pack(32, [10, 11, 12, 13]))
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x04, 0xCA, 0x00],
                        {2: pack(32, [10, 11, 12, 13])})
                self.assertEqual(m.xmm[1], pack(32, [10, 10, 10, 10]))
            with self.subTest(mod=mod.__name__, op="vpermilpd"):
                m = run(mod, CASES["vpermilpd"],
                        {2: pack(64, [100, 101])})
                self.assertEqual(m.xmm[1], pack(64, [101, 100]))
                m = run(mod, [0x62, 0xF3, 0xFD, 0x08, 0x05, 0xCA, 0x02],
                        {2: pack(64, [100, 101])})
                self.assertEqual(m.xmm[1], pack(64, [100, 101]))
                m = run(mod, [0x62, 0xF3, 0xFD, 0x08, 0x05, 0xCA, 0x04],
                        {2: pack(64, [100, 101])})
                self.assertEqual(m.xmm[1], pack(64, [100, 100]))
            with self.subTest(mod=mod.__name__, op="mem-ps"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x04, 0x48, 0x01, 0x1B],
                        {}, {0: 0x1000},
                        {0x1010: pack(32, [10, 11, 12, 13])})
                self.assertEqual(m.xmm[1], pack(32, [13, 12, 11, 10]))
            with self.subTest(mod=mod.__name__, op="mem-pd"):
                m = run(mod, [0x62, 0xF3, 0xFD, 0x08, 0x05, 0x48, 0xFF, 0x03],
                        {}, {0: 0x1000},
                        {0x0FF0: pack(64, [100, 101])})
                self.assertEqual(m.xmm[1], pack(64, [101, 101]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x04, 0xD2, 0x1B],
                        {2: pack(32, [10, 11, 12, 13])})
                self.assertEqual(m.xmm[2], pack(32, [13, 12, 11, 10]))

if __name__ == "__main__":
    unittest.main()
