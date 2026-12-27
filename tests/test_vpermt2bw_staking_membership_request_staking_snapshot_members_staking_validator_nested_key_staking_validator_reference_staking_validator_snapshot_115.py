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


CASES = {"vpermt2b": [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
         "vpermt2w": [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB]}
IDX_B = [0, 16, 1, 17, 31, 15, 32, 255, 2, 18, 3, 19, 4, 20, 5, 21]
OUT_B = [0x00, 0x80, 0x01, 0x81, 0x8F, 0x0F, 0x00, 0x8F,
         0x02, 0x82, 0x03, 0x83, 0x04, 0x84, 0x05, 0x85]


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
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0x7D, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermt2b"):
                m = run(mod, CASES["vpermt2b"],
                        {1: pack(8, list(range(16))),
                         2: pack(8, IDX_B),
                         3: pack(8, [0x80 + i for i in range(16)])})
                self.assertEqual(m.xmm[1], pack(8, OUT_B))
            with self.subTest(mod=mod.__name__, op="vpermt2w"):
                m = run(mod, CASES["vpermt2w"],
                        {1: pack(16, [0x100 + i for i in range(8)]),
                         2: pack(16, [0, 8, 1, 9, 15, 7, 16, 0xFFFF]),
                         3: pack(16, [0x200 + i for i in range(8)])})
                self.assertEqual(m.xmm[1], pack(16, [0x100, 0x200, 0x101,
                    0x201, 0x207, 0x107, 0x100, 0x207]))
            with self.subTest(mod=mod.__name__, op="mem-b"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0x48, 0x01],
                        {1: pack(8, list(range(16))),
                         2: pack(8, IDX_B)},
                        {0: 0x1000},
                        {0x1010: pack(8, [0x80 + i for i in range(16)])})
                self.assertEqual(m.xmm[1], pack(8, OUT_B))
            with self.subTest(mod=mod.__name__, op="alias-src"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xC9],
                        {1: pack(8, list(range(16))),
                         2: pack(8, IDX_B)})
                self.assertEqual(m.xmm[1], pack(8, [0, 0, 1, 1, 15, 15, 0,
                    15, 2, 2, 3, 3, 4, 4, 5, 5]))


if __name__ == "__main__":
    unittest.main()
