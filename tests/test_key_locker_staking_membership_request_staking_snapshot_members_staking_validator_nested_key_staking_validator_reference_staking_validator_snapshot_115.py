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
EXPECTED = {'staking_membership_request115': ['encodekey128', 'encodekey256', 'loadiwkey', 'aesenc128kl', 'aesdec128kl', 'aesenc256kl', 'aesdec256kl'], 'staking_snapshot_members115': ['encodekey128', 'encodekey256', 'loadiwkey', 'aesenc128kl', 'aesdec128kl', 'aesenc256kl', 'aesdec256kl'], 'staking_validator_nested_key115': ['encodekey128', 'encodekey256', 'loadiwkey', 'aesenc128kl', 'aesdec128kl', 'aesenc256kl', 'aesdec256kl'], 'staking_validator_reference115': ['encodekey128', 'encodekey256', 'loadiwkey', 'aesenc128kl', 'aesdec128kl', 'aesenc256kl', 'aesdec256kl'], 'staking_validator_snapshot115': ['encodekey128', 'encodekey256', 'loadiwkey', 'aesenc128kl', 'aesdec128kl', 'aesenc256kl', 'aesdec256kl']}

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
    "encodekey128": [0xF3, 0x0F, 0x38, 0xFA, 0xC1],
    "encodekey256": [0xF3, 0x0F, 0x38, 0xFB, 0xD3],
    "loadiwkey": [0xF3, 0x0F, 0x38, 0xDC, 0xDC],
    "aesenc128kl": [0xF3, 0x0F, 0x38, 0xDC, 0x0B],
    "aesdec128kl": [0xF3, 0x0F, 0x38, 0xDD, 0x0B],
    "aesenc256kl": [0xF3, 0x0F, 0x38, 0xDE, 0x0B],
    "aesdec256kl": [0xF3, 0x0F, 0x38, 0xDF, 0x0B],
}
NOOP = ()
HALT = tuple(CASES)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                raw = CASES[op]
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
            with self.subTest(mod=mod.__name__):
                # DC splits on mod: mod=11 is loadiwkey, memory
                # is aesenc128kl; neither may claim the other.
                self.assertEqual(dec(mod, CASES["loadiwkey"]).a, ("x", 3))
                self.assertEqual(dec(mod, CASES["loadiwkey"]).b, ("x", 4))
                self.assertEqual(dec(mod, CASES["aesenc128kl"]).a, ("x", 1))
                self.assertEqual(dec(mod, CASES["encodekey128"]).a, ("r", 0))
                self.assertEqual(dec(mod, CASES["encodekey128"]).b, ("r", 1))
                # Memory encodekey and register aes*kl are #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xF3, 0x0F, 0x38, 0xFA, 0x03])
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xF3, 0x0F, 0x38, 0xDD, 0xC3])
                # Without the F3 prefix these are not Key Locker.
                try:
                    self.assertNotIn(dec(mod, [0x0F, 0x38, 0xFA, 0xC1]).op,
                                     CASES)
                except mod.EvidenceError:
                    pass

    def test_execute(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                with self.subTest(mod=mod.__name__, op=op):
                    if op in NOOP:
                        m = run(mod, CASES[op], {1: 0x1234},
                                {0: 0xAA, 1: 0xBB, 3: 0x1000},
                                {0x1000: 0xDEAD})
                        self.assertEqual(m.regs[0], 0xAA)
                        self.assertEqual(m.regs[1], 0xBB)
                        self.assertEqual(m.xmm[1], 0x1234)
                        self.assertFalse(m.cf or m.zf or m.sf or m.of)
                        self.assertEqual(m.memory.read(0x1000, 2), 0xDEAD)
                    else:
                        with self.assertRaises(mod.Halt):
                            run(mod, CASES[op], {}, {3: 0x1000})


if __name__ == "__main__":
    unittest.main()
