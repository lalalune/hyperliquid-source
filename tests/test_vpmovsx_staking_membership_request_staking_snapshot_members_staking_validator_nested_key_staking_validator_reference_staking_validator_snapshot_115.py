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


CASES = {'vpmovsxbw': [196, 226, 121, 32, 193], 'vpmovsxbd': [196, 226, 121, 33, 193], 'vpmovsxbq': [196, 226, 121, 34, 193], 'vpmovsxwd': [196, 226, 121, 35, 193], 'vpmovsxwq': [196, 226, 121, 36, 193], 'vpmovsxdq': [196, 226, 121, 37, 193]}


def pack(lanes, size):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (8 * size * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 1))
                    mem = raw[:-1] + [0]
                    self.assertEqual(dec(mod, mem).op, op)
        # Extended registers: vpmovsxbw xmm8, xmm9.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [196, 66, 121, 32, 193])
                self.assertEqual((row.a, row.b), (("x", 8), ("x", 9)))
                # VEX.vvvv is reserved (must be 1111b): #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [196, 226, 113, 32, 193])

    def test_execute(self):
        # (op, source xmm1, expected xmm0); high source bits set
        # where they must be ignored, sign bits set to prove
        # sign-extension rather than zero-extension.
        cases = [
            ("vpmovsxbw", 0x03FE028001FF7F81,
             pack([0xFF81, 0x7F, 0xFFFF, 1, 0xFF80, 2, 0xFFFE, 3], 2)),
            ("vpmovsxbd", 0xFFFFFFFF04030281,
             pack([0xFFFFFF81, 2, 3, 4], 4)),
            ("vpmovsxbq", 0xFFFFFFFFFFFF8001,
             pack([1, 0xFFFFFFFFFFFFFF80], 8)),
            ("vpmovsxwd", pack([0x8001, 0x7FFF, 0xFFFF, 1], 2),
             pack([0xFFFF8001, 0x7FFF, 0xFFFFFFFF, 1], 4)),
            ("vpmovsxwq", 0xFFFFFFFF8000FFFF,
             pack([0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFF8000], 8)),
            ("vpmovsxdq", pack([0xFFFFFFFF, 0x80000000], 4),
             pack([0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF80000000], 8)),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, src, expected in cases:
                    m = run(mod, CASES[op], {0: (1 << 128) - 1, 1: src})
                    self.assertEqual(m.xmm[0], expected, op)
                # Memory forms read only the source size: bytes
                # past it are sentinel 0xFF and must not leak in.
                mem_cases = [
                    ("vpmovsxbw", 0x03FE028001FF7F81,
                     pack([0xFF81, 0x7F, 0xFFFF, 1, 0xFF80, 2, 0xFFFE, 3], 2)),
                    ("vpmovsxbd", 0xFFFFFFFF04030281,
                     pack([0xFFFFFF81, 2, 3, 4], 4)),
                    ("vpmovsxbq", 0xFFFFFFFFFFFF8001,
                     pack([1, 0xFFFFFFFFFFFFFF80], 8)),
                    ("vpmovsxwd", 0x0001FFFF7FFF8001,
                     pack([0xFFFF8001, 0x7FFF, 0xFFFFFFFF, 1], 4)),
                    ("vpmovsxwq", 0xFFFFFFFF8000FFFF,
                     pack([0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFF8000], 8)),
                    ("vpmovsxdq", 0x80000000FFFFFFFF,
                     pack([0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF80000000], 8)),
                ]
                for op, mem, expected in mem_cases:
                    raw = CASES[op][:-1] + [0]
                    m = run(mod, raw, {0: (1 << 128) - 1},
                            {0: 0x1000}, {0x1000: mem})
                    self.assertEqual(m.xmm[0], expected, op + " mem")

if __name__ == "__main__":
    unittest.main()
