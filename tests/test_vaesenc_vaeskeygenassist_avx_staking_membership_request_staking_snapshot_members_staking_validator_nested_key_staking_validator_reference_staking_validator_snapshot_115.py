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


CASES = {'vaesenc': [196, 226, 113, 220, 194], 'vaesenclast': [196, 226, 113, 221, 194], 'vaesdec': [196, 226, 113, 222, 194], 'vaesdeclast': [196, 226, 113, 223, 194], 'vaesimc': [196, 226, 121, 219, 194], 'vaeskeygenassist': [196, 227, 121, 223, 194, 27]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        # FIPS-197 state/key; expected values are the exact
        # AES round outputs (verified against a hardware
        # AES-NI implementation), bytes low to high.
        state = int.from_bytes(bytes.fromhex(
            "00112233445566778899aabbccddeeff"), "little")
        key = int.from_bytes(bytes(range(16)), "little")
        expect = {
            "vaesenc": "6378e4daf062fd71a50f36ffdee684ac",
            "vaesenclast": "63fdae151feb2ec4ccc899fe478f3de5",
            "vaesdec": "dde602c226743f6f00073ca86ff44fbf",
            "vaesdeclast": "52c8600182e69ff99fe49e762bf4dd69",
        }
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, wanted in expect.items():
                    m = run(mod, CASES[op], {1: state, 2: key})
                    self.assertEqual(
                        m.xmm[0].to_bytes(16, "little").hex(),
                        wanted, op)
                    row = dec(mod, CASES[op])
                    self.assertEqual((row.op, row.cc), (op, 1))
                m = run(mod, CASES["vaesimc"], {2: state})
                self.assertEqual(
                    m.xmm[0].to_bytes(16, "little").hex(),
                    "aaff88ddeebbcc992277005566334411")
                # imm8 0x1B Rcon on the state dwords
                m = run(mod, CASES["vaeskeygenassist"], {2: state})
                self.assertEqual(
                    m.xmm[0].to_bytes(16, "little").hex(),
                    "1bfc33f5e733f51b4bc12816da28164b")
                row = dec(mod, CASES["vaeskeygenassist"])
                self.assertEqual((row.op, row.target),
                                 ("vaeskeygenassist", 0x1B))
                # memory round key: zeroed memory is a zero key
                m = run(mod, [0xC4, 0xE2, 0x71, 0xDC, 0x02],
                        {1: state}, regs={2: 0x1000})
                self.assertEqual(
                    m.xmm[0].to_bytes(16, "little").hex(),
                    "6379e6d9f467fb76ad063cf4d2eb8aa3")
                # memory source for vaesimc: zero stays zero
                m = run(mod, [0xC4, 0xE2, 0x79, 0xDB, 0x02],
                        {}, regs={2: 0x1000})
                self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()
