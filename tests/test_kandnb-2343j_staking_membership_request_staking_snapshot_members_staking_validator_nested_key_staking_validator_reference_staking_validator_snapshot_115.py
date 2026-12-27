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


# kandnb/kandnw k1, k2, k3 (2-byte VEX); kandnd/kandnq (3-byte VEX W=1)
CASES = {"kandnb": [0xC5, 0xED, 0x42, 0xCB],
         "kandnw": [0xC5, 0xEC, 0x42, 0xCB],
         "kandnd": [0xC4, 0xE1, 0xED, 0x42, 0xCB],
         "kandnq": [0xC4, 0xE1, 0xEC, 0x42, 0xCB]}

S1 = 0x0123456789ABCDEF
S2 = 0xFF00FF00FF00FFFF
# Native-verified: ~S1 & S2 truncated per width
RESULT = {"kandnb": 0x10, "kandnw": 0x3210,
          "kandnd": 0x76003210, "kandnq": 0xFE00BA0076003210}
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("k", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0xC5, 0xEC, 0x42, 0xC3])
                self.assertEqual((row.op, row.a), ("kandnw", ("k", 0)))
                row = dec(mod, [0xC5, 0xCC, 0x42, 0xFD])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("kandnw", ("k", 7), ("k", 5), 6))
                row = dec(mod, [0xC4, 0xE1, 0xEC, 0x42, 0xFD])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("kandnq", ("k", 7), ("k", 5), 2))
                # VEX bit2 cleared, pp=F3/F2, R
                # cleared (dest
                # above k7), source1 encoding k9,
                # memory r/m, wrong opcode (41 is
                # kand), 3-byte W=0 non-canonical
                # b/w forms, m-mmmm != 0F, X or B
                # cleared, legacy/REX prefix before
                # VEX, and the EVEX form.
                for raw in ([0xC5, 0xE8, 0x42, 0xCB],
                            [0xC5, 0xEE, 0x42, 0xCB],
                            [0xC5, 0xEA, 0x42, 0xCB],
                            [0xC5, 0xEB, 0x42, 0xCB],
                            [0xC5, 0x6C, 0x42, 0xCB],
                            [0xC5, 0xB0, 0x42, 0xCB],
                            [0xC5, 0xEC, 0x42, 0x08],
                            [0xC5, 0xEC, 0x41, 0xCB],
                            [0xC5, 0xEC, 0xFF, 0xCB],
                            [0xC4, 0xE1, 0x6D, 0x42, 0xCB],
                            [0xC4, 0xE1, 0x6C, 0x42, 0xCB],
                            [0xC4, 0xE2, 0xED, 0x42, 0xCB],
                            [0xC4, 0xA1, 0xED, 0x42, 0xCB],
                            [0xC4, 0xC1, 0xED, 0x42, 0xCB],
                            [0xC4, 0x61, 0xED, 0x42, 0xCB],
                            [0xC4, 0xE1, 0xEE, 0x42, 0xCB],
                            [0x66, 0xC5, 0xEC, 0x42, 0xCB],
                            [0x48, 0xC5, 0xEC, 0x42, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x42, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {}, k={1: OLDK, 2: S1, 3: S2})
                    self.assertEqual(m.k[1], RESULT[name])
            with self.subTest(mod=mod.__name__, op="dest-k0"):
                m = run(mod, [0xC5, 0xEC, 0x42, 0xC3], {},
                        k={0: OLDK, 2: S1, 3: S2})
                self.assertEqual(m.k[0], 0x3210)
            with self.subTest(mod=mod.__name__, op="k7-k6-k5"):
                m = run(mod, [0xC5, 0xCC, 0x42, 0xFD], {},
                        k={7: OLDK, 6: S1, 5: S2})
                self.assertEqual(m.k[7], 0x3210)
            with self.subTest(mod=mod.__name__, op="alias-all"):
                # kandnw k3, k3, k3: ~x & x == 0
                m = run(mod, [0xC5, 0xE4, 0x42, 0xDB], {},
                        k={3: S2})
                self.assertEqual(m.k[3], 0)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # kandnw k2, k2, k3
                m = run(mod, [0xC5, 0xEC, 0x42, 0xD3], {},
                        k={2: S1, 3: S2})
                self.assertEqual(m.k[2], 0x3210)
            with self.subTest(mod=mod.__name__, op="zero-src2"):
                m = run(mod, CASES["kandnq"], {},
                        k={1: OLDK, 2: S1, 3: 0})
                self.assertEqual(m.k[1], 0)


if __name__ == "__main__":
    unittest.main()
