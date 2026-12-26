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
SKIP = {}
ENC = {
    "crc32b": [0xF2, 0x0F, 0x38, 0xF0, 0xC1],
    "crc32l": [0xF2, 0x0F, 0x38, 0xF1, 0xC1],
    "crc32w": [0x66, 0xF2, 0x0F, 0x38, 0xF1, 0xC1],
    "crc32q": [0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC1],
    "movbel": [0x0F, 0x38, 0xF0, 0x01],
    "movbew": [0x66, 0x0F, 0x38, 0xF0, 0x01],
    "movbeq": [0x48, 0x0F, 0x38, 0xF0, 0x01],
    "movbestore": [0x0F, 0x38, 0xF1, 0x01],
}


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


def run(mod, raw, regs):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


class Crc32MovbeTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for mod in self.active("crc32"):
            with self.subTest(mod=mod.__name__):
                self.assertEqual(dec(mod, ENC["crc32b"]).op, "crc32")
                self.assertEqual(dec(mod, ENC["crc32b"]).cc, 1)
                self.assertEqual(dec(mod, ENC["crc32l"]).cc, 4)
                self.assertEqual(dec(mod, ENC["crc32w"]).cc, 2)
                self.assertEqual(dec(mod, ENC["crc32q"]).cc, 8)
                self.assertEqual(dec(mod, ENC["crc32q"]).width, 8)
        for mod in self.active("movbe"):
            with self.subTest(mod=mod.__name__):
                self.assertEqual(dec(mod, ENC["movbel"]).op, "movbe")
                self.assertEqual(dec(mod, ENC["movbew"]).width, 2)
                self.assertEqual(dec(mod, ENC["movbeq"]).width, 8)
                self.assertEqual(dec(mod, ENC["movbestore"]).op, "movbe")

    def test_crc32(self):
        # Expected values verified on SSE4.2 hardware, seed 0x12345678.
        for mod in self.active("crc32"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["crc32b"], {0: 0x12345678, 1: 0xAB})
                self.assertEqual(m.regs[0], 0xC0912609)
                m = run(mod, ENC["crc32l"], {0: 0x12345678, 1: 0xDEADBEEF})
                self.assertEqual(m.regs[0], 0xF3ED4B20)
                m = run(mod, ENC["crc32w"], {0: 0x12345678, 1: 0xBEEF})
                self.assertEqual(m.regs[0], 0xD78220DC)
                m = run(mod, ENC["crc32q"],
                        {0: 0xFFFFFFFF12345678, 1: 0xDEADBEEFCAFEBABE})
                self.assertEqual(m.regs[0], 0x77820B81)

    def test_movbe(self):
        for mod in self.active("movbe"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["movbel"], {1: 0x1000})
                m2 = run(mod, ENC["movbel"], {1: 0x1000})
                self.assertEqual(m2.regs[0], 0)
                machine = run(mod, ENC["movbel"], {1: 0x1000})
                machine.memory.write(0x1000, 8, 0xDEADBEEFCAFEBABE)
                machine.step(dec(mod, ENC["movbel"]))
                self.assertEqual(machine.regs[0], 0xBEBAFECA)
                machine.step(dec(mod, ENC["movbew"]))
                self.assertEqual(machine.regs[0] & 0xFFFF, 0xBEBA)
                machine.step(dec(mod, ENC["movbeq"]))
                self.assertEqual(machine.regs[0], 0xBEBAFECAEFBEADDE)
                machine.regs[0] = 0xDEADBEEF
                machine.step(dec(mod, ENC["movbestore"]))
                self.assertEqual(machine.memory.read(0x1000, 4), 0xEFBEADDE)

if __name__ == "__main__":
    unittest.main()
