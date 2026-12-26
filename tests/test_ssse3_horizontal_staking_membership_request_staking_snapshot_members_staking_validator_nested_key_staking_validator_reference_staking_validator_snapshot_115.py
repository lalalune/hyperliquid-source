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
    "phaddw": [0x66, 0x0F, 0x38, 0x01, 0xC1],
    "phaddd": [0x66, 0x0F, 0x38, 0x02, 0xC1],
    "phaddsw": [0x66, 0x0F, 0x38, 0x03, 0xC1],
    "pmaddubsw": [0x66, 0x0F, 0x38, 0x04, 0xC1],
    "phsubw": [0x66, 0x0F, 0x38, 0x05, 0xC1],
    "phsubd": [0x66, 0x0F, 0x38, 0x06, 0xC1],
    "phsubsw": [0x66, 0x0F, 0x38, 0x07, 0xC1],
    "pmulhrsw": [0x66, 0x0F, 0x38, 0x0B, 0xC1],
}
LEFT = 0x9B8A7968574635241302F1E0CFBEAD9C
RIGHT = 0xA1AEBBC8D5E2EFFC091623303D4A5764
# Expected results verified on SSSE3 hardware.
EXPECTED = {
    "phaddw": 0x5D76C5DE2C4694AE14F28C6A04E27D5A,
    "phaddd": 0x7791ABC446607A94F2D0AE8CE2C19F7C,
    "phaddsw": 0x8000C5DE2C467FFF14F27FFF04E28000,
    "phsubw": 0x1A1A1A1A1A1A1A1ADDDEDDDEDEDEDDDE,
    "phsubd": 0x3434343434343434BBBBBBBCBCBBBBBC,
    "phsubsw": 0x1A1A1A1A1A1A1A1A7FFFDDDEDEDEDDDE,
    "pmaddubsw": 0x9A47C8A3E92FFBEB00D74AF3683F77BB,
    "pmulhrsw": 0x4A07BF4CE349F95A0159FC1EE8E5C7C0,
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


class Ssse3HorizontalTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode_and_step(self):
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)
                    m = run(mod, raw, {0: LEFT, 1: RIGHT})
                    self.assertEqual(m.xmm[0], EXPECTED[op])

    def test_wrap_vs_saturate(self):
        # Words low to high: 20000, 20000, 1, -1, 32767, 32767,
        # -32768, -32768 in both operands (hardware-verified).
        extreme = 0x800080007FFF7FFFFFFF00014E204E20
        cases = {"phaddw": 0x0000FFFE00009C400000FFFE00009C40,
                  "phaddsw": 0x80007FFF00007FFF80007FFF00007FFF,
                  "phsubw": 0x00000000000200000000000000020000,
                  "phsubsw": 0x00000000000200000000000000020000}
        for op, expected in cases.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, ENC[op], {0: extreme, 1: extreme})
                    self.assertEqual(m.xmm[0], expected)

if __name__ == "__main__":
    unittest.main()
