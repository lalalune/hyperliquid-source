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


class XsaveTests(unittest.TestCase):
    def test_decode_and_execute(self):
        cases = {"xsave": [0x0F, 0xAE, 0x20],
                 "xrstor": [0x0F, 0xAE, 0x28],
                 "xsaveopt": [0x0F, 0xAE, 0x30],
                 "xrstors": [0x0F, 0xC7, 0x18],
                 "xsavec": [0x0F, 0xC7, 0x20],
                 "xsaves": [0x0F, 0xC7, 0x28],
                 "xsetbv": [0x0F, 0x01, 0xD1]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x0F, 0xAE, 0x20], {}, regs={0: 0x5000})
                m.xmm[0] = 0x112233445566778899AABBCCDDEEFF00
                m.step(dec(mod, [0x0F, 0xAE, 0x20]))  # xsave [rax]
                self.assertEqual(m.memory.read(0x50A0, 16), m.xmm[0])
                # header XSTATE_BV at +512: x87 + SSE bits set
                self.assertEqual(m.memory.read(0x5200, 8), 0x3)
                m.xmm[0] = 0
                m.step(dec(mod, [0x0F, 0xAE, 0x28]))  # xrstor [rax]
                self.assertEqual(m.xmm[0],
                                 0x112233445566778899AABBCCDDEEFF00)
                for raw in ([0x0F, 0xAE, 0x30], [0x0F, 0xC7, 0x20],
                            [0x0F, 0xC7, 0x28]):
                    m.step(dec(mod, raw))
                    self.assertEqual(m.memory.read(0x50A0, 16),
                                     0x112233445566778899AABBCCDDEEFF00)
                m.xmm[0] = 0
                m.step(dec(mod, [0x0F, 0xC7, 0x18]))  # xrstors [rax]
                self.assertEqual(m.xmm[0],
                                 0x112233445566778899AABBCCDDEEFF00)
                m.regs[1] = 0
                m.regs[2] = 0x7
                m.step(dec(mod, [0x0F, 0x01, 0xD1]))  # xsetbv

if __name__ == "__main__":
    unittest.main()
