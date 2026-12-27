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


# Masked forms: vptestnmb k1{k2}, xmm2, xmm3;
# vptestnmw k2{k6}, xmm2, xmm3;
# vptestnmd k3{k5}, xmm2, [rax+16];
# vptestnmq k4{k7}, xmm2, xmm3.
CASES = {"vptestnmb": [0x62, 0xF2, 0x6E, 0x0A, 0x26, 0xCB],
         "vptestnmw": [0x62, 0xF2, 0xEE, 0x0E, 0x26, 0xD3],
         "vptestnmd": [0x62, 0xF2, 0x6E, 0x0D, 0x27, 0x58, 0x01],
         "vptestnmq": [0x62, 0xF2, 0xEE, 0x0F, 0x27, 0xE3]}
DEST = {"vptestnmb": 1, "vptestnmw": 2, "vptestnmd": 3, "vptestnmq": 4}
CC = {"vptestnmb": 2 | (2 << 8), "vptestnmw": 2 | (6 << 8),
      "vptestnmd": 2 | (5 << 8), "vptestnmq": 2 | (7 << 8)}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


ALL_B = pack(8, [0xFF] * 16)
SRC_B = pack(8, [0 if i % 3 == 0 else 0x10 for i in range(16)])
ALL_W = pack(16, [0xFFFF] * 8)
SRC_W = pack(16, [5 if i % 2 == 0 else 0 for i in range(8)])
ALL_D = pack(32, [0xFFFFFFFF] * 4)
SRC_D = pack(32, [0, 7, 0, 9])
ALL_Q = pack(64, [(1 << 64) - 1] * 2)
SRC_Q = pack(64, [0, 3])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.cc),
                                     (("k", DEST[name]), CC[name]))
                    if name == "vptestnmd":
                        self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                    else:
                        self.assertEqual(row.b, ("x", 3))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x0A, 0x26, 0x48, 0xFF])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vptestnmb", ("k", 1), "m", -16,
                                  2 | (2 << 8)))
                # aaa=0 (unmasked, separate form), z=1,
                # 256-bit, broadcast, V' cleared, wrong
                # pp (66), U=0, wrong mm, dest k above
                # k7 (R cleared, R' cleared), second
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6E, 0x08, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x8A, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x2A, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x1A, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x02, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x26, 0xCB],
                            [0x62, 0xF2, 0x6A, 0x0A, 0x26, 0xCB],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x26, 0xCB],
                            [0x62, 0x72, 0x6E, 0x0A, 0x26, 0xCB],
                            [0x62, 0xE2, 0x6E, 0x0A, 0x26, 0xCB],
                            [0x62, 0xB2, 0x6E, 0x0A, 0x26, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ/VL vectors.  Old dest
            # preset all-ones proves bits outside the
            # writemask are zeroed, not merged.
            with self.subTest(mod=mod.__name__, op="vptestnmb"):
                m = run(mod, CASES["vptestnmb"], {2: ALL_B, 3: SRC_B},
                        k={1: 0xFFFF, 2: 0xAAAA})
                self.assertEqual(m.k[1], 0x8208)
                m = run(mod, CASES["vptestnmb"], {2: ALL_B, 3: SRC_B},
                        k={1: 0xFFFF, 2: 0})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="vptestnmw"):
                m = run(mod, CASES["vptestnmw"], {2: ALL_W, 3: SRC_W},
                        k={2: 0xFF, 6: 0x55})
                self.assertEqual(m.k[2], 0)
                m = run(mod, CASES["vptestnmw"], {2: ALL_W, 3: SRC_W},
                        k={2: 0xFF, 6: 0xF0})
                self.assertEqual(m.k[2], 0xA0)
            with self.subTest(mod=mod.__name__, op="vptestnmd-mem"):
                m = run(mod, CASES["vptestnmd"], {2: ALL_D}, {0: 0x1000},
                        {0x1010: SRC_D}, k={3: 0xF, 5: 0x5})
                self.assertEqual(m.k[3], 0x5)
            with self.subTest(mod=mod.__name__, op="vptestnmq"):
                m = run(mod, CASES["vptestnmq"], {2: ALL_Q, 3: SRC_Q},
                        k={4: 0x3, 7: 0x2})
                self.assertEqual(m.k[4], 0)
                m = run(mod, CASES["vptestnmq"], {2: ALL_Q, 3: SRC_Q},
                        k={4: 0x3, 7: 0x3})
                self.assertEqual(m.k[4], 0x1)
            with self.subTest(mod=mod.__name__, op="and-semantics"):
                # 0xF0 & 0x0F == 0 sets the bit; lane 1
                # 0xF0 & 0x10 != 0 clears it.
                src = pack(8, [0x0F, 0x10] + [0x0F] * 14)
                m = run(mod, CASES["vptestnmb"],
                        {2: pack(8, [0xF0] * 16), 3: src},
                        k={1: 0, 2: 0xFFFF})
                self.assertEqual(m.k[1], 0xFFFD)
            with self.subTest(mod=mod.__name__, op="mem-b"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x0A, 0x26, 0x48, 0xFF],
                        {2: ALL_B}, {0: 0x1000}, {0x0FF0: SRC_B},
                        k={1: 0xFFFF, 2: 0xAAAA})
                self.assertEqual(m.k[1], 0x8208)
            with self.subTest(mod=mod.__name__, op="dest-aliases-mask"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x0A, 0x26, 0xD3],
                        {2: ALL_B, 3: SRC_B}, k={2: 0xAAAA})
                self.assertEqual(m.k[2], 0x8208)


if __name__ == "__main__":
    unittest.main()
