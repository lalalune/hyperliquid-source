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


CASES = {"vcompressps": [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0xD1],
         "vcompresspd": [0x62, 0xF2, 0xFD, 0x08, 0x8A, 0xD1]}
PS_SRC = sum(v << (32 * i) for i, v in enumerate(
    [0x11111111, 0x7FC00001, 0x33333333, 0xFF800000]))
PD_SRC = 0x1111111122222222 | (0x7FF8000000000001 << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 2), None))
            with self.subTest(mod=mod.__name__):
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x88, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x18, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x28, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x75, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0x92, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xE2, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0x50, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vcompressps"):
                m = run(mod, CASES["vcompressps"], {1: (1 << 128) - 1, 2: PS_SRC})
                self.assertEqual(m.xmm[1], PS_SRC)
            with self.subTest(mod=mod.__name__, op="vcompresspd"):
                m = run(mod, CASES["vcompresspd"], {1: (1 << 128) - 1, 2: PD_SRC})
                self.assertEqual(m.xmm[1], PD_SRC)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0xC9], {1: PS_SRC})
                self.assertEqual(m.xmm[1], PS_SRC)


if __name__ == "__main__":
    unittest.main()
