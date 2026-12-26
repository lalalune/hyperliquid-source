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


# Two-byte VEX forms: vmovddup/vmovsldup/vmovshdup xmm0, xmm1.
CASES = {'vmovddup': [197, 251, 18, 193],
         'vmovsldup': [197, 250, 18, 193],
         'vmovshdup': [197, 250, 22, 193]}
# Three-byte VEX extended forms: xmm8, xmm9.
EXT = {'vmovddup': [196, 65, 123, 18, 193],
       'vmovsldup': [196, 65, 122, 18, 193],
       'vmovshdup': [196, 65, 122, 22, 193]}


def pack32(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (32 * i)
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
                    self.assertEqual(dec(mod, raw[:-1] + [0]).op, op)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.b),
                                     (op, ("x", 8), ("x", 9)))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # VEX.vvvv is reserved (must be 1111b): #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 243, 18, 193])

    def test_execute(self):
        src = pack32([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        expected = {
            "vmovddup": 0x22222222111111112222222211111111,
            "vmovsldup": pack32([0x11111111, 0x11111111,
                                 0x33333333, 0x33333333]),
            "vmovshdup": pack32([0x22222222, 0x22222222,
                                 0x44444444, 0x44444444]),
        }
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    m = run(mod, raw, {0: (1 << 128) - 1, 1: src})
                    self.assertEqual(m.xmm[0], expected[op], op)
                    # Memory form; for vmovddup the bytes past
                    # the m64 source are sentinel 0xFF and must
                    # not leak into the result.
                    mem = src if op != "vmovddup" else (
                        (src & ((1 << 64) - 1)) | (0xFFFFFFFFFFFFFFFF << 64))
                    m = run(mod, raw[:-1] + [0], {0: (1 << 128) - 1},
                            {0: 0x1000}, {0x1000: mem})
                    self.assertEqual(m.xmm[0], expected[op], op + " mem")
                    # Extended registers execute.
                    m = run(mod, EXT[op], {9: src})
                    self.assertEqual(m.xmm[8], expected[op], op + " ext")

if __name__ == "__main__":
    unittest.main()
