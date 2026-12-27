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


# Native assembler encodings, k1 dest, k2 src1, k3 src2 (knot: k1, k2)
CASES = {
    "kaddb": [0xC5, 0xED, 0x4A, 0xCB], "kandb": [0xC5, 0xED, 0x41, 0xCB],
    "kandnb": [0xC5, 0xED, 0x42, 0xCB], "korb": [0xC5, 0xED, 0x45, 0xCB],
    "kxorb": [0xC5, 0xED, 0x47, 0xCB], "kxnorb": [0xC5, 0xED, 0x46, 0xCB],
    "knotb": [0xC5, 0xF9, 0x44, 0xCA],
    "kaddw": [0xC5, 0xEC, 0x4A, 0xCB], "kandw": [0xC5, 0xEC, 0x41, 0xCB],
    "kandnw": [0xC5, 0xEC, 0x42, 0xCB], "korw": [0xC5, 0xEC, 0x45, 0xCB],
    "kxorw": [0xC5, 0xEC, 0x47, 0xCB], "kxnorw": [0xC5, 0xEC, 0x46, 0xCB],
    "knotw": [0xC5, 0xF8, 0x44, 0xCA],
    "kaddd": [0xC4, 0xE1, 0xED, 0x4A, 0xCB],
    "kandd": [0xC4, 0xE1, 0xED, 0x41, 0xCB],
    "kandnd": [0xC4, 0xE1, 0xED, 0x42, 0xCB],
    "kord": [0xC4, 0xE1, 0xED, 0x45, 0xCB],
    "kxord": [0xC4, 0xE1, 0xED, 0x47, 0xCB],
    "kxnord": [0xC4, 0xE1, 0xED, 0x46, 0xCB],
    "knotd": [0xC4, 0xE1, 0xF9, 0x44, 0xCA],
    "kaddq": [0xC4, 0xE1, 0xEC, 0x4A, 0xCB],
    "kandq": [0xC4, 0xE1, 0xEC, 0x41, 0xCB],
    "kandnq": [0xC4, 0xE1, 0xEC, 0x42, 0xCB],
    "korq": [0xC4, 0xE1, 0xEC, 0x45, 0xCB],
    "kxorq": [0xC4, 0xE1, 0xEC, 0x47, 0xCB],
    "kxnorq": [0xC4, 0xE1, 0xEC, 0x46, 0xCB],
    "knotq": [0xC4, 0xE1, 0xF8, 0x44, 0xCA],
}
A = 0xDEADBEEFCAFEBABE
B = 0x0F0F0F0F0F0F0F0F
# Native AVX512BW/DQ execution vectors (upper bits zeroed)
EXPECT = {
    "b": {"kadd": 0xCD, "kand": 0x0E, "kandn": 0x01, "kor": 0xBF,
          "kxor": 0xB1, "kxnor": 0x4E, "knot": 0x41},
    "w": {"kadd": 0xC9CD, "kandn": 0x0501, "knot": 0x4541},
    "d": {"kadd": 0xDA0DC9CD, "kandn": 0x05010501, "knot": 0x35014541},
    "q": {"kadd": 0xEDBCCDFEDA0DC9CD, "kandn": 0x0102010005010501,
          "knot": 0x2152411035014541, "kxnor": 0x2E5D4E1F3A0E4A4E},
}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual(row.a, ("k", 1))
                    self.assertEqual(row.width,
                                     {"b": 1, "w": 2, "d": 4, "q": 8}[name[-1]])
                    if name.startswith("knot"):
                        self.assertEqual((row.b, row.cc), (("k", 2), None))
                    else:
                        self.assertEqual((row.b, row.cc), (("k", 3), 2))
            with self.subTest(mod=mod.__name__):
                # k7 dest, k6 src1, k5 src2; k0 dest
                row = dec(mod, [0xC5, 0xCD, 0x4A, 0xFD])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("kaddb", ("k", 7), ("k", 5), 6))
                row = dec(mod, [0xC5, 0xF4, 0x41, 0xC7])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("kandw", ("k", 0), ("k", 7), 1))
                # three-byte VEX W=0 byte/word forms (native-accepted)
                row = dec(mod, [0xC4, 0xE1, 0x6D, 0x4A, 0xCB])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("kaddb", ("k", 1), ("k", 3), 2))
                row = dec(mod, [0xC4, 0xE1, 0x79, 0x44, 0xCA])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("knotb", ("k", 1), ("k", 2), None))
                # Invalid: binary VEX.L=0, knot VEX.L=1, knot
                # vvvv!=1111, wrong pp (F2/F3), wrong mmmmm
                # (0F38), VEX.R cleared, VEX.X cleared, mod!=3,
                # src1 above k7 (vvvv high bit clear).
                for raw in ([0xC5, 0xE9, 0x4A, 0xCB],
                            [0xC5, 0xFD, 0x44, 0xCA],
                            [0xC5, 0xF1, 0x44, 0xCA],
                            [0xC5, 0xEE, 0x4A, 0xCB],
                            [0xC5, 0xEF, 0x4A, 0xCB],
                            [0xC4, 0xE2, 0xED, 0x4A, 0xCB],
                            [0xC5, 0x6D, 0x4A, 0xCB],
                            [0xC4, 0xA1, 0xED, 0x4A, 0xCB],
                            [0xC5, 0xED, 0x4A, 0x0B],
                            [0xC5, 0xA5, 0x4A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                suffix, base = name[-1], name[:-1]
                if base not in EXPECT[suffix]:
                    continue
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {}, k={1: 0xFF, 2: A, 3: B})
                    self.assertEqual(m.k[1], EXPECT[suffix][base])
            with self.subTest(mod=mod.__name__, op="alias-dest-src1"):
                # kaddb k2, k2, k3 wraps at 8 bits
                m = run(mod, [0xC5, 0xED, 0x4A, 0xD3], {},
                        k={2: 0xFF, 3: 0x02})
                self.assertEqual(m.k[2], 0x01)
            with self.subTest(mod=mod.__name__, op="knot-alias"):
                m = run(mod, [0xC5, 0xF9, 0x44, 0xD2], {}, k={2: 0x0F})
                self.assertEqual(m.k[2], 0xF0)
            with self.subTest(mod=mod.__name__, op="k0-dest"):
                m = run(mod, [0xC5, 0xF4, 0x41, 0xC7], {},
                        k={1: 0xFF00, 7: 0x0FF0})
                self.assertEqual(m.k[0], 0x0F00)


if __name__ == "__main__":
    unittest.main()
