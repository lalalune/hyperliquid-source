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
EXPECTED = {'staking_membership_request115': ['serialize', 'pconfig', 'enqcmd', 'enqcmds', 'hreset', 'tpause', 'umonitor', 'umwait'], 'staking_snapshot_members115': ['serialize', 'pconfig', 'enqcmd', 'enqcmds', 'hreset', 'tpause', 'umonitor', 'umwait'], 'staking_validator_nested_key115': ['serialize', 'pconfig', 'enqcmd', 'enqcmds', 'hreset', 'tpause', 'umonitor', 'umwait'], 'staking_validator_reference115': ['serialize', 'pconfig', 'enqcmd', 'enqcmds', 'hreset', 'tpause', 'umonitor', 'umwait'], 'staking_validator_snapshot115': ['serialize', 'pconfig', 'hreset', 'tpause', 'umonitor', 'umwait']}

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
    "serialize": [0x0F, 0x01, 0xE8],
    "pconfig": [0x0F, 0x01, 0xC5],
    "enqcmd": [0xF2, 0x0F, 0x38, 0xF8, 0x03],
    "enqcmds": [0xF3, 0x0F, 0x38, 0xF8, 0x03],
    "hreset": [0xF3, 0x0F, 0x3A, 0xF0, 0xC0, 0x00],
    "tpause": [0x66, 0x0F, 0xAE, 0xF1],
    "umonitor": [0xF3, 0x0F, 0xAE, 0xF1],
    "umwait": [0xF2, 0x0F, 0xAE, 0xF2],
}
NOOP = ("serialize", "hreset", "tpause", "umonitor", "umwait")
HALT = ("pconfig", "enqcmd", "enqcmds")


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
                # Prefixed serialize is not serialize.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x66, 0x0F, 0x01, 0xE8])
                if "enqcmd" in EXPECTED[mod.__name__]:
                    # Register source is #UD, not a portal.
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xF2, 0x0F, 0x38, 0xF8, 0xC3])
                    row = dec(mod, [0xF2, 0x48, 0x0F, 0x38, 0xF8, 0x18])
                    self.assertEqual((row.op, row.a), ("enqcmd", ("r", 3)))
                if "hreset" in EXPECTED[mod.__name__]:
                    self.assertEqual(
                        dec(mod, [0xF3, 0x0F, 0x3A, 0xF0, 0xC0, 0x01]).cc, 1)
                if "tpause" in EXPECTED[mod.__name__]:
                    self.assertEqual(dec(mod, CASES["tpause"]).a, ("r", 1))
                    # 0F AE F8 is the sfence form, never tpause.
                    try:
                        self.assertNotEqual(
                            dec(mod, [0x66, 0x0F, 0xAE, 0xF8]).op, "tpause")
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
