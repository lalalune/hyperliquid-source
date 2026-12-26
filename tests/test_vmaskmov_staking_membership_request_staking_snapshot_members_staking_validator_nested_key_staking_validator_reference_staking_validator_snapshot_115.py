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


CASES = {'vmaskmovps_load': [196, 226, 113, 44, 0], 'vmaskmovpd_load': [196, 226, 113, 45, 0], 'vmaskmovps_store': [196, 226, 113, 46, 0], 'vmaskmovpd_store': [196, 226, 113, 47, 0]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op,
                                     op.rsplit("_", 1)[0])
        # Memory operand is required: mod=3 must not decode.
        for raw in CASES.values():
            bad = raw[:-1] + [0xC0]
            for mod in MODS:
                with self.subTest(mod=mod.__name__, raw=bad):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)

    def test_execute(self):
        def pack(lanes, size):
            value = 0
            for i, lane in enumerate(lanes):
                value |= lane << (8 * size * i)
            return value
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # ps load: lanes 0,2 masked on; 1,3 off -> zero.
                mem = pack([0xA0A0A0A0, 0xA1A1A1A1,
                            0xA2A2A2A2, 0xA3A3A3A3], 4)
                mask = pack([0x80000000, 0x7FFFFFFF,
                             0x80000001, 0], 4)
                m = run(mod, CASES["vmaskmovps_load"], {1: mask},
                        {0: 0x1000}, {0x1000: mem})
                self.assertEqual(m.xmm[0], pack(
                    [0xA0A0A0A0, 0, 0xA2A2A2A2, 0], 4))
                # pd load: lane 0 off, lane 1 on.
                mem = pack([0xB0B0B0B0B0B0B0B0,
                            0xB1B1B1B1B1B1B1B1], 8)
                mask = pack([0x7FFFFFFFFFFFFFFF,
                             0x8000000000000000], 8)
                m = run(mod, CASES["vmaskmovpd_load"], {1: mask},
                        {0: 0x1000}, {0x1000: mem})
                self.assertEqual(m.xmm[0], pack(
                    [0, 0xB1B1B1B1B1B1B1B1], 8))
                # ps store: lanes 1,3 written, 0,2 keep sentinel.
                sentinel = pack([0x11111111, 0x22222222,
                                 0x33333333, 0x44444444], 4)
                src = pack([0xC0C0C0C0, 0xC1C1C1C1,
                            0xC2C2C2C2, 0xC3C3C3C3], 4)
                mask = pack([0, 0x80000000, 0x7FFFFFFF,
                             0xFFFFFFFF], 4)
                m = run(mod, CASES["vmaskmovps_store"],
                        {0: src, 1: mask}, {0: 0x1000},
                        {0x1000: sentinel})
                self.assertEqual(m.memory.read(0x1000, 16), pack(
                    [0x11111111, 0xC1C1C1C1,
                     0x33333333, 0xC3C3C3C3], 4))
                # pd store: lane 0 written, lane 1 keeps sentinel.
                sentinel = pack([0x5555555555555555,
                                 0x6666666666666666], 8)
                src = pack([0xD0D0D0D0D0D0D0D0,
                            0xD1D1D1D1D1D1D1D1], 8)
                mask = pack([0x8000000000000000, 0], 8)
                m = run(mod, CASES["vmaskmovpd_store"],
                        {0: src, 1: mask}, {0: 0x1000},
                        {0x1000: sentinel})
                self.assertEqual(m.memory.read(0x1000, 16), pack(
                    [0xD0D0D0D0D0D0D0D0, 0x6666666666666666], 8))

if __name__ == "__main__":
    unittest.main()
