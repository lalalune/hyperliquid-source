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


ENC = {"paddb": 0xFC, "paddw": 0xFD, "paddd": 0xFE, "paddq": 0xD4,
       "psubb": 0xF8, "psubw": 0xF9, "psubd": 0xFA, "psubq": 0xFB}


class PaddPsubTests(unittest.TestCase):
    def test_decode(self):
        for op, opcode in ENC.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, [0x66, 0x0F, opcode, 0xC1])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 1))
                    # memory source form decodes too
                    self.assertEqual(
                        dec(mod, [0x66, 0x0F, opcode, 0x08]).op, op)

    def test_execute_wraparound(self):
        ones_b = int.from_bytes(b"\x01" * 16, "little")
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                def go(op, left, right):
                    return run(mod, [0x66, 0x0F, ENC[op], 0xC1],
                               {0: left, 1: right}).xmm[0]
                # byte lanes wrap, no carry into the next lane
                self.assertEqual(go("paddb", (1 << 128) - 1, ones_b), 0)
                self.assertEqual(go("paddb", 0xFF, 0x01), 0)
                self.assertEqual(go("psubb", 0, ones_b), (1 << 128) - 1)
                self.assertEqual(go("psubb", 0x0100, 0x0001), 0x01FF)
                # word lanes
                self.assertEqual(go("paddw", 0xFFFF, 1), 0)
                self.assertEqual(go("paddw", 0x7FFF, 1), 0x8000)
                self.assertEqual(go("psubw", 0, 1), 0xFFFF)
                self.assertEqual(go("psubw", 0x00010000, 1), 0x0001FFFF)
                # dword lanes
                self.assertEqual(go("paddd", 0xFFFFFFFF, 1), 0)
                self.assertEqual(
                    go("paddd", (7 << 32) | 0xFFFFFFFF, 1), 7 << 32)
                self.assertEqual(go("psubd", 0, 1), 0xFFFFFFFF)
                # qword lanes, high qword untouched by low wrap
                self.assertEqual(
                    go("paddq", (5 << 64) | ((1 << 64) - 1), 1), 5 << 64)
                self.assertEqual(go("psubq", 0, 1), (1 << 64) - 1)
                self.assertEqual(
                    go("psubq", 5 << 64, 1), (5 << 64) | ((1 << 64) - 1))

if __name__ == "__main__":
    unittest.main()
