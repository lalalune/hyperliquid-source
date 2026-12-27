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


CASES = {"vblendmps": [0x62, 0xF2, 0x6D, 0x08, 0x65, 0xCB],
         "vblendmpd": [0x62, 0xF2, 0xED, 0x08, 0x65, 0xCB]}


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
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x65, 0x48, 0x01],
                            [0x62, 0xF2, 0xED, 0x08, 0x65, 0x48, 0x01]):
                    row = dec(mod, raw)
                    self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x65, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x65, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x65, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x65, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x65, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vblendmps"):
                m = run(mod, CASES["vblendmps"],
                        {2: pack(32, [1, 2, 3, 4]),
                         3: pack(32, [10, 20, 30, 40])})
                self.assertEqual(m.xmm[1], pack(32, [10, 20, 30, 40]))
            with self.subTest(mod=mod.__name__, op="vblendmpd"):
                m = run(mod, CASES["vblendmpd"],
                        {2: pack(64, [1, 2]), 3: pack(64, [10, 20])})
                self.assertEqual(m.xmm[1], pack(64, [10, 20]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x65, 0x48, 0x01],
                        {2: pack(32, [1, 2, 3, 4])}, {0: 0x1000},
                        {0x1010: pack(32, [10, 20, 30, 40])})
                self.assertEqual(m.xmm[1], pack(32, [10, 20, 30, 40]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x65, 0xC9],
                        {1: pack(32, [7, 8, 9, 10]),
                         2: pack(32, [1, 2, 3, 4])})
                self.assertEqual(m.xmm[1], pack(32, [7, 8, 9, 10]))


if __name__ == "__main__":
    unittest.main()
