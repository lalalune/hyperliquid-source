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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpcmpub k1, xmm2, xmm3, imm8 / vpcmpuw k1, xmm2, xmm3, imm8
BASE = {"vpcmpub": [0x62, 0xF3, 0x6D, 0x08, 0x3E, 0xCB],
        "vpcmpuw": [0x62, 0xF3, 0xED, 0x08, 0x3E, 0xCB]}
HIGH = {"vpcmpub": [0x62, 0xD3, 0x2D, 0x08, 0x3E, 0xF9, 5],
        "vpcmpuw": [0x62, 0xD3, 0xAD, 0x08, 0x3E, 0xF9, 1]}
MEM = {"vpcmpub": [0x62, 0xF3, 0x6D, 0x08, 0x3E, 0x49, 0x01, 2],
       "vpcmpuw": [0x62, 0xF3, 0xED, 0x08, 0x3E, 0x49, 0x01, 2]}
SIB = [0x62, 0xD3, 0x6D, 0x08, 0x3E, 0x4C, 0x80, 0x01, 1]

# Native vectors (unsigned elements): predicate results
# for imm8 0..7 (eq/lt/le/false/neq/nlt/nle/true).
A_BYTES = [0x00, 0x80, 0xFF, 0xFF, 0x05, 0x00, 0x07, 0x00,
           0xFE, 0xFF, 0x00, 0x00, 0x34, 0x12, 0xFF, 0x7F]
B_BYTES = [0xFF, 0x7F, 0x01, 0x00, 0x05, 0x00, 0x03, 0x00,
           0xFF, 0xFF, 0x00, 0x80, 0x35, 0x12, 0x00, 0x80]
SRC1 = sum(b << (8 * i) for i, b in enumerate(A_BYTES))
SRC2 = sum(b << (8 * i) for i, b in enumerate(B_BYTES))
RESULT = {"vpcmpub": [0x26B0, 0x9901, 0xBFB1, 0, 0xD94F,
                     0x66FE, 0x404E, 0xFFFF],
          "vpcmpuw": [0x04, 0xF0, 0xF4, 0, 0xFB, 0x0F, 0x0B, 0xFF]}
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, base in BASE.items():
                with self.subTest(mod=mod.__name__, op=name):
                    for imm in range(8):
                        row = dec(mod, base + [imm])
                        self.assertEqual((row.op, row.a, row.b,
                                          row.size, row.cc,
                                          row.target),
                                         (name, ("k", 1), ("x", 3),
                                          7, 2, imm))
                    # imm8 high bits ignored natively.
                    self.assertEqual(dec(mod, base + [0xFF]).target, 7)
                    self.assertEqual(dec(mod, base + [8]).target, 0)
                    row = dec(mod, HIGH[name])
                    self.assertEqual((row.a, row.b, row.cc, row.size),
                                     (("k", 7), ("x", 9), 10, 7))
                    row = dec(mod, MEM[name])
                    self.assertEqual((row.b, row.size, row.target),
                                     (("m", 1, None, 1, 16, False), 8, 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.size, row.target),
                                 (("m", 8, 0, 4, 16, False), 9, 1))
                # L'L=01/10 (ymm/zmm), aaa=1/2 (masked),
                # z, z+aaa, EVEX.b register/memory,
                # pp none/F3/F2, m-mmmm 0F/0F38
                # V'=0 (xmm18), X=0 (xmm19),
                # R=0, R'=0, opcode 3F (vpcmpb signed),
                # legacy/REX prefix before EVEX, VEX.
                for raw in ([0x62, 0xF3, 0x6D, 0x28, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x48, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x09, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x88, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x18, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x18, 0x3E, 0x49, 0x10, 0],
                            [0x62, 0xF3, 0xED, 0x18, 0x3E, 0x49, 0x08, 0],
                            [0x62, 0xF3, 0x6C, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x00, 0x3E, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0x73, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xE3, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x3F, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0xC5, 0xF9, 0x3E, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, base in BASE.items():
                with self.subTest(mod=mod.__name__, op=name):
                    for imm in range(8):
                        m = run(mod, base + [imm],
                                {2: SRC1, 3: SRC2}, k={1: OLDK})
                        self.assertEqual(m.k[1], RESULT[name][imm])
                    m = run(mod, HIGH[name], {10: SRC1, 9: SRC2},
                            k={7: OLDK})
                    self.assertEqual(m.k[7],
                                     RESULT[name][HIGH[name][-1]])
                    m = run(mod, MEM[name], {2: SRC1}, {1: 0x1000},
                            {0x1010: SRC2}, k={1: OLDK})
                    self.assertEqual(m.k[1], RESULT[name][2])
            with self.subTest(mod=mod.__name__, op="sib"):
                m = run(mod, SIB, {2: SRC1}, {8: 0x1000, 0: 0},
                        {0x1010: SRC2}, k={1: OLDK})
                self.assertEqual(m.k[1], RESULT["vpcmpub"][1])


if __name__ == "__main__":
    unittest.main()
