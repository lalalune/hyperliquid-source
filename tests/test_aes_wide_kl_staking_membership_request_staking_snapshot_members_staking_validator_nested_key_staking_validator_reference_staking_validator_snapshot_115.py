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
EXPECTED = {'staking_membership_request115': ['aesencwide128kl', 'aesdecwide128kl', 'aesencwide256kl', 'aesdecwide256kl'], 'staking_snapshot_members115': ['aesencwide128kl', 'aesdecwide128kl', 'aesencwide256kl', 'aesdecwide256kl'], 'staking_validator_nested_key115': ['aesencwide128kl', 'aesdecwide128kl', 'aesencwide256kl', 'aesdecwide256kl'], 'staking_validator_reference115': ['aesencwide128kl', 'aesdecwide128kl', 'aesencwide256kl', 'aesdecwide256kl'], 'staking_validator_snapshot115': ['aesencwide128kl', 'aesdecwide128kl', 'aesencwide256kl', 'aesdecwide256kl']}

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


CASES = {
    "aesencwide128kl": [0xF3, 0x0F, 0x38, 0xD8, 0x03],
    "aesdecwide128kl": [0xF3, 0x0F, 0x38, 0xD8, 0x0B],
    "aesencwide256kl": [0xF3, 0x0F, 0x38, 0xD8, 0x13],
    "aesdecwide256kl": [0xF3, 0x0F, 0x38, 0xD8, 0x1B],
}
CC = {"aesencwide128kl": 128, "aesdecwide128kl": 128,
      "aesencwide256kl": 256, "aesdecwide256kl": 256}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                raw = CASES[op]
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual(row.a[0], "m")
                    self.assertEqual(row.a[1], 3)
                    self.assertEqual(row.cc, CC[op])
            with self.subTest(mod=mod.__name__):
                # Register operand and /4 are not wide KL AES.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xF3, 0x0F, 0x38, 0xD8, 0xC3])
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xF3, 0x0F, 0x38, 0xD8, 0x23])
                # F2 is not the mandatory F3 prefix.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xF2, 0x0F, 0x38, 0xD8, 0x03])
                # REX.R does not extend the opcode extension.
                row = dec(mod, [0xF3, 0x44, 0x0F, 0x38, 0xD8, 0x03])
                self.assertEqual(row.op, "aesencwide128kl")
                # SIB addressing still parses as memory.
                row = dec(mod, [0xF3, 0x0F, 0x38, 0xD8, 0x04, 0x18])
                self.assertEqual((row.op, row.size),
                                 ("aesencwide128kl", 6))

    def test_execute_halts(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                with self.subTest(mod=mod.__name__, op=op):
                    with self.assertRaises(mod.Halt):
                        run(mod, CASES[op], {}, {3: 0x1000},
                            {0x1000: 0xDEAD})


if __name__ == "__main__":
    unittest.main()
