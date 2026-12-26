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


CASES = {
    'vexpandps': [0x62, 0xF2, 0x7D, 0x08, 0x88, 0xCA],
    'vexpandpd': [0x62, 0xF2, 0xFD, 0x08, 0x88, 0xCA],
    'vpexpandd': [0x62, 0xF2, 0x7D, 0x08, 0x89, 0xCA],
    'vpexpandq': [0x62, 0xF2, 0xFD, 0x08, 0x89, 0xCA],
    'vcompressps': [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0xD1],
    'vcompresspd': [0x62, 0xF2, 0xFD, 0x08, 0x8A, 0xD1],
    'vpcompressd': [0x62, 0xF2, 0x7D, 0x08, 0x8B, 0xD1],
    'vpcompressq': [0x62, 0xF2, 0xFD, 0x08, 0x8B, 0xD1],
}
SRC = int.from_bytes(bytes((i * 37 + 11) & 0xFF for i in range(16)),
                     "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 2)))
                    # L'L=01, writemask, zeroing, broadcast,
                    # V'=0, pp!=66, vvvv!=1111, R' extended,
                    # wrong map, X-extended register r/m and
                    # opcode 8C are not this unmasked form.
                    for bad in ([0x62, raw[1], raw[2], 0x28] + raw[4:],
                                [0x62, raw[1], raw[2], 0x09] + raw[4:],
                                [0x62, raw[1], raw[2], 0x88] + raw[4:],
                                [0x62, raw[1], raw[2], 0x18] + raw[4:],
                                [0x62, raw[1], raw[2], 0x00] + raw[4:],
                                [0x62, raw[1], raw[2] & 0xFC, 0x08]
                                + raw[4:],
                                [0x62, raw[1], raw[2] ^ 0x08, 0x08]
                                + raw[4:],
                                [0x62, raw[1] & 0xEF, raw[2], 0x08]
                                + raw[4:],
                                [0x62, (raw[1] & 0xFC) | 1, raw[2],
                                 0x08] + raw[4:],
                                [0x62, raw[1] & 0xBF, raw[2], 0x08]
                                + raw[4:],
                                [0x62, raw[1], raw[2], 0x08, 0x8C,
                                 raw[5]]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
            with self.subTest(mod=mod.__name__):
                # Extended registers: xmm9 and xmm11.
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0x88, 0xCB])
                self.assertEqual((row.a, row.b),
                                 (("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0x8A, 0xCB])
                self.assertEqual((row.a, row.b),
                                 (("x", 11), ("x", 9)))
                # Memory operands, EVEX disp8 scaled by 16.
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x88, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x88,
                                0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x8A,
                                0x50, 0x01])
                self.assertEqual(row.a, ("m", 0, None, 1, 16, False))
                self.assertEqual(row.b, ("x", 2))

    def test_execute(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    # Unmasked: all 128 bits copy unchanged.
                    m = run(mod, raw, {1: 0xDEAD, 2: SRC})
                    self.assertEqual(m.xmm[1], SRC)
                    self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__):
                # Expand from memory via scaled disp8.
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x88,
                              0x48, 0x01],
                        {}, {0: 0x1000}, {0x1010: SRC})
                self.assertEqual(m.xmm[1], SRC)
                # Compress to memory via scaled disp8.
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x8A,
                              0x50, 0x01],
                        {2: SRC}, {0: 0x1000})
                self.assertEqual(m.memory.read(0x1010, 16), SRC)
                # Extended registers both directions.
                m = run(mod, [0x62, 0x52, 0x7D, 0x08, 0x88, 0xCB],
                        {11: SRC})
                self.assertEqual(m.xmm[9], SRC)
                m = run(mod, [0x62, 0x52, 0x7D, 0x08, 0x8A, 0xCB],
                        {9: SRC})
                self.assertEqual(m.xmm[11], SRC)


if __name__ == "__main__":
    unittest.main()
