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


CASES = {'vdpps': [196, 227, 113, 64, 194, 255],
         'vdppd': [196, 227, 113, 65, 194, 49]}


def fvec(*vals):
    return int.from_bytes(struct.pack("<4f", *vals), "little")


def dvec(*vals):
    return int.from_bytes(struct.pack("<2d", *vals), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.cc, 1)
                    self.assertEqual(row.target, raw[5])
                    mem = list(raw)
                    mem[4] = 0x00
                    self.assertEqual(dec(mod, mem).b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vdpps imm8 FF: all four products summed
                # (5+12+21+32=70) into every lane
                m = run(mod, CASES["vdpps"],
                        {1: fvec(1, 2, 3, 4), 2: fvec(5, 6, 7, 8)})
                self.assertEqual(m.xmm[0], fvec(70, 70, 70, 70))
                # vdpps imm8 51: products 0 and 2 selected
                # (5+21=26), only lane 0 receives the sum
                raw = CASES["vdpps"][:5] + [0x51]
                m = run(mod, raw,
                        {1: fvec(1, 2, 3, 4), 2: fvec(5, 6, 7, 8)})
                self.assertEqual(m.xmm[0], fvec(26, 0, 0, 0))
                # vdpps imm8 E1: NaN in the unselected
                # lane 0 product does not propagate
                raw = CASES["vdpps"][:5] + [0xE1]
                m = run(mod, raw,
                        {1: fvec(float("nan"), 1, 1, 1),
                         2: fvec(1, 1, 1, 1)})
                self.assertEqual(m.xmm[0], fvec(3, 0, 0, 0))
                # vdpps imm8 00: nothing selected or masked
                raw = CASES["vdpps"][:5] + [0x00]
                m = run(mod, raw,
                        {1: fvec(1, 2, 3, 4), 2: fvec(5, 6, 7, 8)})
                self.assertEqual(m.xmm[0], 0)
                # vdppd imm8 31: both products summed
                # (3+8=11), only lane 0 receives the sum
                m = run(mod, CASES["vdppd"],
                        {1: dvec(1, 2), 2: dvec(3, 4)})
                self.assertEqual(m.xmm[0], dvec(11, 0))
                # vdppd imm8 13: only product 0 selected,
                # both lanes receive it
                raw = CASES["vdppd"][:5] + [0x13]
                m = run(mod, raw, {1: dvec(1, 2), 2: dvec(3, 4)})
                self.assertEqual(m.xmm[0], dvec(3, 3))
                # vdppd imm8 00: zero result
                raw = CASES["vdppd"][:5] + [0x00]
                m = run(mod, raw, {1: dvec(1, 2), 2: dvec(3, 4)})
                self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()
