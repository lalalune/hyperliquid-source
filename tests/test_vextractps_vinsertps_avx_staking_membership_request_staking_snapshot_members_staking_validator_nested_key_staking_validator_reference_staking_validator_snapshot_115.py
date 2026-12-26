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


CASES = {'vextractps': [196, 227, 121, 23, 200, 2], 'vinsertps': [196, 227, 113, 33, 194, 78]}


def lanes(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(4)]


def pack(vals):
    value = 0
    for i, v in enumerate(vals):
        value |= (v & 0xFFFFFFFF) << (32 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="ext"):
                row = dec(mod, [0xC4, 0x43, 0x79, 0x17, 0xC8, 0x01])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vextractps", ("r", 8), ("x", 9)))
                row = dec(mod, [0xC4, 0x43, 0x31, 0x21, 0xC2, 0xE4])
                self.assertEqual((row.op, row.a, row.cc),
                                 ("vinsertps", ("x", 8), 9))

    def test_execute(self):
        a = pack([10, 20, 30, 40])
        b = pack([100, 200, 300, 400])
        src = pack([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vextractps eax, xmm1, 2; r32 zero-extends
                m = run(mod, CASES["vextractps"], {1: src},
                        {0: 0xFFFFFFFF00000000})
                self.assertEqual(m.regs[0], 0x33333333)
                # vinsertps xmm0, xmm1, xmm2, 0x4e: src lane 1
                # (200) into lane 0, zmask 1110 zeroes lanes 1-3
                m = run(mod, CASES["vinsertps"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0]), [200, 0, 0, 0])
                # imm 0xe4: src lane 3 (400) into lane 2, then
                # zmask 0100 zeroes lane 2 again
                m = run(mod, [0xC4, 0xE3, 0x71, 0x21, 0xC2, 0xE4],
                        {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0]), [10, 20, 0, 40])
                # memory forms: vextractps [rax], xmm1, 3 and
                # vinsertps xmm0, xmm1, [rax], 0x10
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = False
                machine.of = machine.pf = machine.af = False
                machine.regs[0] = 0x1000
                machine.xmm[1] = src
                machine.step(dec(mod, [0xC4, 0xE3, 0x79, 0x17,
                                       0x08, 0x03]))
                self.assertEqual(machine.memory.read(0x1000, 4),
                                 0x44444444)
                machine.xmm[1] = a
                machine.memory.write(0x1000, 4, 0xDEADBEEF)
                machine.step(dec(mod, [0xC4, 0xE3, 0x71, 0x21,
                                       0x00, 0x10]))
                self.assertEqual(lanes(machine.xmm[0]),
                                 [10, 0xDEADBEEF, 30, 40])

if __name__ == "__main__":
    unittest.main()
