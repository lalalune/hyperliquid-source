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


# vptestnmd k1, xmm2, xmm3 / vptestnmq k1, xmm2, xmm3
CASES = {"vptestnmd": [0x62, 0xF2, 0x6E, 0x08, 0x27, 0xCB],
         "vptestnmq": [0x62, 0xF2, 0xEE, 0x08, 0x27, 0xCB]}
HIGH = {"vptestnmd": [0x62, 0xD2, 0x2E, 0x08, 0x27, 0xF9],
        "vptestnmq": [0x62, 0xD2, 0xAE, 0x08, 0x27, 0xF9]}
MEM = {"vptestnmd": [0x62, 0xF2, 0x6E, 0x08, 0x27, 0x49, 0x01],
       "vptestnmq": [0x62, 0xF2, 0xEE, 0x08, 0x27, 0x49, 0x01]}
SIB = [0x62, 0xD2, 0x6E, 0x08, 0x27, 0x4C, 0x80, 0x01]

# Native vectors: dest bit i = 1 iff AND of element i
# is zero; nmd gives 0xe, nmq gives 0x2.
A_BYTES = [0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
           0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
B_BYTES = [0x0F, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00,
           0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]
SRC1 = sum(b << (8 * i) for i, b in enumerate(A_BYTES))
SRC2 = sum(b << (8 * i) for i, b in enumerate(B_BYTES))
RESULT = {"vptestnmd": 0xE, "vptestnmq": 0x2}
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b,
                                      row.size, row.cc),
                                     (name, ("k", 1), ("x", 3), 6, 2))
                    row = dec(mod, HIGH[name])
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 7), ("x", 9), 10))
                    row = dec(mod, MEM[name])
                    self.assertEqual((row.b, row.size),
                                     (("m", 1, None, 1, 16, False), 7))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.size),
                                 (("m", 8, 0, 4, 16, False), 8))
                # L'L=01/10 (ymm/zmm), aaa=1/2 (masked),
                # z, z+aaa, EVEX.b register/memory,
                # pp none/66 (vptestmd)/F2, m-mmmm
                # 0F/0F3A, V'=0 (xmm18), X=0 (xmm19),
                # R=0, R'=0, opcode 26 (vptestnmd), legacy/REX
                # prefix before EVEX, VEX form.
                for raw in ([0x62, 0xF2, 0x6E, 0x28, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x48, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x09, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x88, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x8A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x18, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x18, 0x27, 0x49, 0x10],
                            [0x62, 0xF2, 0xEE, 0x18, 0x27, 0x49, 0x08],
                            [0x62, 0xF2, 0x6C, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x27, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0x27, 0xCB],
                            [0x62, 0xF3, 0x6E, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x00, 0x27, 0xCB],
                            [0x62, 0xB2, 0x6E, 0x08, 0x27, 0xCB],
                            [0x62, 0x72, 0x6E, 0x08, 0x27, 0xCB],
                            [0x62, 0xE2, 0x6E, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x26, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6E, 0x08, 0x27, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6E, 0x08, 0x27, 0xCB],
                            [0xC5, 0xF9, 0x27, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {2: SRC1, 3: SRC2}, k={1: OLDK})
                    self.assertEqual(m.k[1], RESULT[name])
                    m = run(mod, HIGH[name], {10: SRC1, 9: SRC2},
                            k={7: OLDK})
                    self.assertEqual(m.k[7], RESULT[name])
                    m = run(mod, MEM[name], {2: SRC1}, {1: 0x1000},
                            {0x1010: SRC2}, k={1: OLDK})
                    self.assertEqual(m.k[1], RESULT[name])
            with self.subTest(mod=mod.__name__, op="sib"):
                m = run(mod, SIB, {2: SRC1}, {8: 0x1000, 0: 0},
                        {0x1010: SRC2}, k={1: OLDK})
                self.assertEqual(m.k[1], RESULT["vptestnmd"])
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vptestnmd"], {2: SRC1, 3: 0},
                        k={1: OLDK})
                self.assertEqual(m.k[1], 0xF)
                m = run(mod, CASES["vptestnmq"], {2: SRC1, 3: 0},
                        k={1: OLDK})
                self.assertEqual(m.k[1], 0x3)
            with self.subTest(mod=mod.__name__, op="ones"):
                m = run(mod, CASES["vptestnmd"],
                        {2: (1 << 128) - 1, 3: (1 << 128) - 1},
                        k={1: OLDK})
                self.assertEqual(m.k[1], 0)
                m = run(mod, CASES["vptestnmq"],
                        {2: (1 << 128) - 1, 3: (1 << 128) - 1},
                        k={1: OLDK})
                self.assertEqual(m.k[1], 0)


if __name__ == "__main__":
    unittest.main()
