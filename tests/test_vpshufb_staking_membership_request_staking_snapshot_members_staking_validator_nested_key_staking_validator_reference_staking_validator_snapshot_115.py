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


CASE = [0x62, 0xF2, 0x6D, 0x08, 0x00, 0xCB]
IDX = [0, 1, 15, 16, 0x80, 0xFF, 0x7F, 0x0A,
       3, 0x83, 14, 2, 0x40, 0xC5, 9, 0x90]
EXP = [0x10, 0x11, 0x1F, 0x10, 0, 0, 0x1F, 0x1A,
       0x13, 0, 0x1E, 0x12, 0x10, 0, 0x19, 0]


def pack(lanes):
    return sum(v << (8 * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual(row.op, "vpshufb")
                self.assertEqual(row.size, len(CASE))
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("x", 3), 2))
                # W=1 form also executes natively.
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0x00, 0xCB])
                self.assertEqual(row.op, "vpshufb")
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x00, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc), ("m", 16, 2))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x00, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x00, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpshufb"):
                m = run(mod, CASE,
                        {2: pack([0x10 + i for i in range(16)]),
                         3: pack(IDX)})
                self.assertEqual(m.xmm[1], pack(EXP))
            with self.subTest(mod=mod.__name__, op="mem-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x00, 0x48, 0x01],
                        {2: pack([0x10 + i for i in range(16)])},
                        {0: 0x1000},
                        {0x1010: pack(IDX)})
                self.assertEqual(m.xmm[1], pack(EXP))
            with self.subTest(mod=mod.__name__, op="alias-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x00, 0xC9],
                        {1: pack(IDX),
                         2: pack([0x10 + i for i in range(16)])})
                self.assertEqual(m.xmm[1], pack(EXP))
            with self.subTest(mod=mod.__name__, op="alias-table"):
                m = run(mod, [0x62, 0xF2, 0x75, 0x08, 0x00, 0xCB],
                        {1: pack([0x10 + i for i in range(16)]),
                         3: pack(IDX)})
                self.assertEqual(m.xmm[1], pack(EXP))


if __name__ == "__main__":
    unittest.main()
