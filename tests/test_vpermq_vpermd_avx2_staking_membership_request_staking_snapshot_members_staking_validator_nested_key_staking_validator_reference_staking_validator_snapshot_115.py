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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


CASES = {'vpermq': [196, 227, 253, 0, 194, 27], 'vpermpd': [196, 227, 253, 1, 194, 27], 'vpermd': [196, 226, 117, 54, 194], 'vpermps': [196, 226, 117, 22, 194]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                q = sum((10 * (i + 1)) << (64 * i) for i in range(4))
                for op in ("vpermq", "vpermpd"):
                    m = run(mod, CASES[op], {2: q})
                    self.assertEqual(
                        [(m.xmm[0] >> (64 * i)) & ((1 << 64) - 1)
                         for i in range(4)], [40, 30, 20, 10])
                src = sum((100 + i) << (32 * i) for i in range(8))
                # index lanes mask to low 3 bits: values above 7 too
                idx = sum((v + 8) << (32 * i) for i, v in
                          enumerate((7, 0, 7, 1, 2, 3, 4, 5)))
                for op in ("vpermd", "vpermps"):
                    m = run(mod, CASES[op], {1: idx, 2: src})
                    self.assertEqual(
                        [(m.xmm[0] >> (32 * i)) & 0xFFFFFFFF
                         for i in range(8)],
                        [107, 100, 107, 101, 102, 103, 104, 105])

if __name__ == "__main__":
    unittest.main()
