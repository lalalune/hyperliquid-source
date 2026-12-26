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
SKIP = {}
ENC = {
    "aesimc": [0x66, 0x0F, 0x38, 0xDB, 0xC1],
    "aesenc": [0x66, 0x0F, 0x38, 0xDC, 0xC1],
    "aesenclast": [0x66, 0x0F, 0x38, 0xDD, 0xC1],
    "aesdec": [0x66, 0x0F, 0x38, 0xDE, 0xC1],
    "aesdeclast": [0x66, 0x0F, 0x38, 0xDF, 0xC1],
}
# Expected results verified on AES-NI hardware with both operands
# holding bytes 00 01 ... 0f in little-endian lane order.
EXPECTED = {
    "aesimc": 0x0104030605000702090C0B0E0D080F0A,
    "aesenc": 0x532F912B6A57D0B856356828465E6B6A,
    "aesenclast": 0x246171F2CE7DDE387CAD04F675656A63,
    "aesdec": 0x5E95B0CAB9F8461F692F1C2A1F94A213,
    "aesdeclast": 0xDAAB4D8DF0603FB799D10C343BA1F252,
}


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


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


class AesTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode_and_step(self):
        state = sum(i << (8 * i) for i in range(16))
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)
                    m = run(mod, raw, {0: state, 1: state})
                    self.assertEqual(m.xmm[0], EXPECTED[op])

    def test_memory_source(self):
        state = sum(i << (8 * i) for i in range(16))
        for mod in self.active("aesenc"):
            with self.subTest(mod=mod.__name__):
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [state] + [0] * 15
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.memory.write(0x1000, 16, state)
                machine.regs[0] = 0x1000
                machine.step(dec(mod, [0x66, 0x0F, 0x38, 0xDC, 0x00]))
                self.assertEqual(machine.xmm[0], EXPECTED["aesenc"])

if __name__ == "__main__":
    unittest.main()
