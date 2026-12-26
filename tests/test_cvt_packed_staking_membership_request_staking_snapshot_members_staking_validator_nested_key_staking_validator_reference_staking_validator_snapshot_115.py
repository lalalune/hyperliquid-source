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
ENC = {
    "cvtdq2ps": [0x0F, 0x5B, 0xC1],
    "cvtps2dq": [0x66, 0x0F, 0x5B, 0xC1],
    "cvttps2dq": [0xF3, 0x0F, 0x5B, 0xC1],
    "cvtpd2dq": [0xF2, 0x0F, 0xE6, 0xC1],
    "cvttpd2dq": [0x66, 0x0F, 0xE6, 0xC1],
    "cvtdq2pd": [0xF3, 0x0F, 0xE6, 0xC1],
}
SRC = {
    "cvtdq2ps": 0x800000000000006401000001fffffffd,
    "cvtps2dq": 0xc020000040200000bfc000003fc00000,
    "cvttps2dq": 0xc020000040200000bfc000003fc00000,
    "cvtpd2dq": 0xc0040000000000003ff8000000000000,
    "cvttpd2dq": 0xc0040000000000003ff8000000000000,
    "cvtdq2pd": 0x90000000901000001fffffffd,
}
# Expected results verified on SSE2/SSE3 hardware.
EXPECTED = {
    "cvtdq2ps": 0xCF00000042C800004B800000C0400000,
    "cvtps2dq": 0xFFFFFFFE00000002FFFFFFFE00000002,
    "cvttps2dq": 0xFFFFFFFE00000002FFFFFFFF00000001,
    "cvtpd2dq": 0x0000000000000000FFFFFFFE00000002,
    "cvttpd2dq": 0x0000000000000000FFFFFFFE00000001,
    "cvtdq2pd": 0x4170000010000000C008000000000000,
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


class CvtPackedTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, raw in ENC.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    m = run(mod, raw, {0: (1 << 128) - 1, 1: SRC[op]})
                    self.assertEqual(m.xmm[0], EXPECTED[op])

    def test_cvtdq2pd_memory_source_exact_size(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                machine = run(mod, [0xF3, 0x0F, 0xE6, 0x00], {}, {0: 0x1000})
                machine.memory.write(0x1000, 8, SRC["cvtdq2pd"] & ((1 << 64) - 1))
                machine.memory.write(0x1008, 8, (1 << 64) - 1)
                machine.step(dec(mod, [0xF3, 0x0F, 0xE6, 0x00]))
                self.assertEqual(machine.xmm[0], EXPECTED["cvtdq2pd"])

if __name__ == "__main__":
    unittest.main()
