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


class SystemTests(unittest.TestCase):
    def test_decode_and_execute(self):
        cases = {"rdtsc": [0x0F, 0x31], "rdtscp": [0x0F, 0x01, 0xF9],
                 "xgetbv": [0x0F, 0x01, 0xD0], "clac": [0x0F, 0x01, 0xCA],
                 "stac": [0x0F, 0x01, 0xCB], "swapgs": [0x0F, 0x01, 0xF8]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x0F, 0x31], {})
                first = (m.regs[2] << 32) | m.regs[0]
                m.step(dec(mod, [0x0F, 0x31]))
                second = (m.regs[2] << 32) | m.regs[0]
                self.assertGreater(second, first)
                m.regs[1] = 0xDEAD
                m.step(dec(mod, [0x0F, 0x01, 0xF9]))       # rdtscp
                self.assertEqual(m.regs[1], 0)
                m.regs[1] = 0
                m.step(dec(mod, [0x0F, 0x01, 0xD0]))       # xgetbv
                self.assertEqual((m.regs[0], m.regs[2]), (7, 0))
                m.step(dec(mod, [0x0F, 0x01, 0xCB]))       # stac
                self.assertTrue(m.ac)
                m.step(dec(mod, [0x0F, 0x01, 0xCA]))       # clac
                self.assertFalse(m.ac)
                m.step(dec(mod, [0x0F, 0x01, 0xF8]))       # swapgs
                state = m.gs_swapped
                m.step(dec(mod, [0x0F, 0x01, 0xF8]))
                self.assertNotEqual(m.gs_swapped, state)

if __name__ == "__main__":
    unittest.main()
