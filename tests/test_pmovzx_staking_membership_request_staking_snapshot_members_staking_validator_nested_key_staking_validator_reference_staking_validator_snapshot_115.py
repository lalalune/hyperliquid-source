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
    "pmovzxbw": [0x66, 0x0F, 0x38, 0x30, 0xC1],
    "pmovzxbd": [0x66, 0x0F, 0x38, 0x31, 0xC1],
    "pmovzxbq": [0x66, 0x0F, 0x38, 0x32, 0xC1],
    "pmovzxwd": [0x66, 0x0F, 0x38, 0x33, 0xC1],
    "pmovzxwq": [0x66, 0x0F, 0x38, 0x34, 0xC1],
    "pmovzxdq": [0x66, 0x0F, 0x38, 0x35, 0xC1],
}
SOURCE = bytes([0x80, 0xFF, 0x01, 0x7F, 0x00, 0xFE, 0x02, 0x81,
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
# Expected results verified on SSE4.1 hardware.
EXPECTED = {
    "pmovzxbw": 0x0081000200FE0000007F000100FF0080,
    "pmovzxbd": 0x0000007F00000001000000FF00000080,
    "pmovzxbq": 0x00000000000000FF0000000000000080,
    "pmovzxwd": 0x000081020000FE0000007F010000FF80,
    "pmovzxwq": 0x0000000000007F01000000000000FF80,
    "pmovzxdq": 0x000000008102FE00000000007F01FF80,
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


class PmovsxTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode_and_step(self):
        source = int.from_bytes(SOURCE, "little")
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)
                    m = run(mod, raw, {0: (1 << 128) - 1, 1: source})
                    self.assertEqual(m.xmm[0], EXPECTED[op])

    def test_memory_source_exact_size(self):
        # pmovzxbq reads a 16-bit memory source; bytes past it in
        # memory must not leak into the result.
        for mod in self.active("pmovzxbq"):
            with self.subTest(mod=mod.__name__):
                machine = run(mod, [0x66, 0x0F, 0x38, 0x32, 0x00],
                              {}, {0: 0x1000})
                machine.memory.write(0x1000, 2, 0xFF80)
                machine.memory.write(0x1002, 14, (1 << 112) - 1)
                machine.step(dec(mod, [0x66, 0x0F, 0x38, 0x32, 0x00]))
                self.assertEqual(machine.xmm[0], EXPECTED["pmovzxbq"])

if __name__ == "__main__":
    unittest.main()
