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



CASES = {'vpbroadcastb': [0xC4, 0xE2, 0x79, 0x78, 0xC2],
                 'vpbroadcastw': [0xC4, 0xE2, 0x79, 0x79, 0xC2],
                 'vpbroadcastd': [0xC4, 0xE2, 0x79, 0x58, 0xC2],
                 'vpbroadcastq': [0xC4, 0xE2, 0x79, 0x59, 0xC2]}

class DecodeTests(unittest.TestCase):
    def test_decode(self):
        cases = {'vpbroadcastb': [0xC4, 0xE2, 0x79, 0x78, 0xC2],
                 'vpbroadcastw': [0xC4, 0xE2, 0x79, 0x79, 0xC2],
                 'vpbroadcastd': [0xC4, 0xE2, 0x79, 0x58, 0xC2],
                 'vpbroadcastq': [0xC4, 0xE2, 0x79, 0x59, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        src = 0x1122334455667788
        expected = {
            "vpbroadcastb": int.from_bytes(b"\x88" * 16, "little"),
            "vpbroadcastw": int.from_bytes(b"\x88\x77" * 8, "little"),
            "vpbroadcastd": int.from_bytes(
                b"\x88\x77\x66\x55" * 4, "little"),
            "vpbroadcastq": src | src << 64,
        }
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, want in expected.items():
                    m = run(mod, CASES[op], {2: src})
                    self.assertEqual(m.xmm[0], want, op)

if __name__ == "__main__":
    unittest.main()
