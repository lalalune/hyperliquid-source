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


CASES = {'vphaddbw': [143, 233, 120, 193, 194], 'vphaddbd': [143, 233, 120, 194, 194], 'vphaddbq': [143, 233, 120, 195, 194], 'vphaddwd': [143, 233, 120, 198, 194], 'vphaddwq': [143, 233, 120, 199, 194], 'vphadddq': [143, 233, 120, 203, 194], 'vphaddubw': [143, 233, 120, 209, 194], 'vphaddubd': [143, 233, 120, 210, 194], 'vphaddubq': [143, 233, 120, 211, 194], 'vphadduwd': [143, 233, 120, 214, 194], 'vphadduwq': [143, 233, 120, 215, 194], 'vphaddudq': [143, 233, 120, 219, 194], 'vphsubbw': [143, 233, 120, 225, 194], 'vphsubwd': [143, 233, 120, 226, 194], 'vphsubdq': [143, 233, 120, 227, 194]}


def pack(lanes, size):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (8 * size * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.size, 5)
                    mem = raw[:-1] + [0]
                    self.assertEqual(dec(mod, mem).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended registers: vphaddbw xmm8, xmm9
                # (8f 49 78 c1 c1, assembler verified).
                row = dec(mod, [0x8F, 0x49, 0x78, 0xC1, 0xC1])
                self.assertEqual((row.a, row.b), (("x", 8), ("x", 9)))
                # VEX/XOP.vvvv is reserved (must be 1111b): #UD,
                # here byte 0x70 instead of 0x78.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x8F, 0xE9, 0x70, 0xC1, 0xC2])
                # L=1 (0x7C) is not a valid XOP form here.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x8F, 0xE9, 0x7C, 0xC1, 0xC2])

    def test_execute(self):
        # Source xmm2 bytes (little-endian lane order):
        # 200 3 127 250 16 255 2 90 33 180 7 240 100 4 130 60.
        # Expected values are the exact horizontal sums /
        # pairwise differences per AMD XOP semantics, with
        # sign extension for the signed forms.
        src = 0x3C820464F007B4215A02FF10FA7F03C8
        cases = [
            ("vphaddbw", 0xFFBE0068FFF7FFD5005C000F0079FFCB),
            ("vphaddbd", 0x26FFFFFFCC0000006B00000044),
            ("vphaddbq", 0xFFFFFFFFFFFFFFF200000000000000AF),
            ("vphaddwd", 0x40E6FFFFA42800005912FFFFFE47),
            ("vphaddwq", 0xFFFFFFFFFFFFE50E0000000000005759),
            ("vphadddq", 0x2C89B88500000000548202D8),
            ("vphaddubw", 0xBE006800F700D5005C010F017900CB),
            ("vphaddubd", 0x126000001CC0000016B00000244),
            ("vphaddubq", 0x2F200000000000003AF),
            ("vphadduwd", 0x40E60001A428000159120000FE47),
            ("vphadduwq", 0x1E50E0000000000025759),
            ("vphaddudq", 0x12C89B88500000001548202D8),
            ("vphsubbw", 0xFF4600600017006DFFA800110085FFC5),
            ("vphsubwd", 0xFFFFC7E2FFFFC41AFFFFA50E00000949),
            ("vphsubdq", 0xFFFFFFFFB385AFBDFFFFFFFFA07C04B8),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, expected in cases:
                    m = run(mod, CASES[op],
                            {0: (1 << 128) - 1, 2: src})
                    self.assertEqual(m.xmm[0], expected, op)
                    # Memory source form gives the same result.
                    raw = CASES[op][:-1] + [0]
                    m = run(mod, raw, {0: (1 << 128) - 1},
                            {0: 0x1000}, {0x1000: src})
                    self.assertEqual(m.xmm[0], expected, op + " mem")

if __name__ == "__main__":
    unittest.main()
