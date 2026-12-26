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


class AeGroupTests(unittest.TestCase):
    def test_decode(self):
        cases = {
            "ldmxcsr": [0x0F, 0xAE, 0x10],
            "stmxcsr": [0x0F, 0xAE, 0x18],
            "clflush": [0x0F, 0xAE, 0x38],
            "clflushopt": [0x66, 0x0F, 0xAE, 0x38],
            "clwb": [0x66, 0x0F, 0xAE, 0x30],
            "rdfsbase": [0xF3, 0x0F, 0xAE, 0xC0],
            "wrfsbase": [0xF3, 0x0F, 0xAE, 0xC8],
            "rdgsbase": [0xF3, 0x0F, 0xAE, 0xD0],
            "wrgsbase": [0xF3, 0x0F, 0xAE, 0xD8],
        }
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_mxcsr_roundtrip_and_bases(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x0F, 0xAE, 0x18], {}, {0: 0x1000})
                self.assertEqual(m.memory.read(0x1000, 4), 0x1F80)
                m.memory.write(0x1000, 4, 0x9FC0)
                m.step(dec(mod, [0x0F, 0xAE, 0x10]))
                m.memory.write(0x1000, 4, 0)
                m.step(dec(mod, [0x0F, 0xAE, 0x18]))
                self.assertEqual(m.memory.read(0x1000, 4), 0x9FC0)
                m.regs[0] = 0x12345000
                m.step(dec(mod, [0xF3, 0x48, 0x0F, 0xAE, 0xC8]))
                m.regs[0] = 0
                m.step(dec(mod, [0xF3, 0x48, 0x0F, 0xAE, 0xC0]))
                self.assertEqual(m.regs[0], 0x12345000)

if __name__ == "__main__":
    unittest.main()
