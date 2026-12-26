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
CASES = {'pcmpistrm': ([102, 15, 58, 98, 193, 0], 6513249, 7955064, 2), 'pcmpistri': ([102, 15, 58, 99, 193, 0], 6513249, 7955064, 6513249), 'pcmpestrm': ([102, 15, 58, 96, 193, 0], 6513249, 7955064, 0), 'pcmpestri': ([102, 15, 58, 97, 193, 0], 6513249, 7955064, 6513249)}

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


class PcmpstrTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

    def test_pcmpstr_index_and_explicit(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                dest = int.from_bytes(b"abc".ljust(16, b"\x00"), "little")
                src = int.from_bytes(b"xby".ljust(16, b"\x00"), "little")
                m = run(mod, [0x66, 0x0F, 0x3A, 0x63, 0xC1, 0x00],
                        {0: dest, 1: src})
                self.assertEqual(m.regs[1], 1)
                self.assertTrue(m.cf)
                # explicit-length substring search: "needle" in
                # "hay needle here!" at index 4, equal-ordered imm8
                dest = int.from_bytes(b"needle".ljust(16, b"\x00"), "little")
                src = int.from_bytes(b"hay needle here!", "little")
                m = run(mod, [0x66, 0x0F, 0x3A, 0x61, 0xC1, 0x0C],
                        {0: dest, 1: src}, regs={0: 6, 2: 16})
                self.assertEqual(m.regs[1], 4)
                # ranges aggregation: src bytes in [a-c] or [x-z]
                dest = int.from_bytes(b"acxz".ljust(16, b"\x00"), "little")
                src = int.from_bytes(b"byd".ljust(16, b"\x00"), "little")
                m = run(mod, [0x66, 0x0F, 0x3A, 0x62, 0xC1, 0x04],
                        {0: dest, 1: src})
                self.assertEqual(m.xmm[0], 0b011)

if __name__ == "__main__":
    unittest.main()
