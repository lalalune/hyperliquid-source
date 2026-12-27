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


# vptestnmd k3, xmm2, xmm3 / k3{k4}; vptestnmq same shape
CASES = {"vptestnmd": [0x62, 0xF2, 0x6E, 0x08, 0x27, 0xDB],
         "vptestnmdm": [0x62, 0xF2, 0x6E, 0x0C, 0x27, 0xDB],
         "vptestnmq": [0x62, 0xF2, 0xEE, 0x08, 0x27, 0xDB],
         "vptestnmqm": [0x62, 0xF2, 0xEE, 0x0C, 0x27, 0xDB]}
# canonical vptestnmd k1, xmm2, xmm3
CANON = [0x62, 0xF2, 0x6E, 0x08, 0x27, 0xCB]

S1 = 0x0F0F0F0F0F0F0F0F << 64 | 0xFF00FF00FF00FF00
S2 = 0xFFFFFFFFFFFFFFFF << 64 | 0x00FF00FF00FF00FF
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name[:-1]
                                     if name.endswith("m") else name)
                    self.assertEqual(row.size, len(raw))
                    aaa = 4 << 8 if name.endswith("m") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 3), ("x", 3), 2 | aaa))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CANON)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vptestnmd", ("k", 1), ("x", 3), 2, 6))
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x08, 0x27, 0x48, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vptestnmd", ("k", 1), "m", 16, 2, 7))
                row = dec(mod, [0x62, 0xF2, 0xEE, 0x09, 0x27, 0x78, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vptestnmq", ("k", 7), "m", 16,
                                  2 | (1 << 8)))
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x08, 0x27, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4]),
                                 ("vptestnmd", "m", -16))
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x08, 0x27, 0xC3])
                self.assertEqual((row.op, row.a), ("vptestnmd", ("k", 0)))
                # source1 xmm15, source2 xmm11,
                # both high (qword form)
                row = dec(mod, [0x62, 0xF2, 0x06, 0x08, 0x27, 0xDB])
                self.assertEqual((row.op, row.cc), ("vptestnmd", 15))
                row = dec(mod, [0x62, 0xD2, 0x6E, 0x08, 0x27, 0xDB])
                self.assertEqual((row.op, row.b), ("vptestnmd", ("x", 11)))
                row = dec(mod, [0x62, 0xD2, 0x86, 0x08, 0x27, 0xDB])
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vptestnmq", ("x", 11), 15))
                # zeroing z (masked and aaa=0), 256-bit,
                # 512-bit, broadcast b, V' cleared
                # (source1 xmm18), wrong pp (none, 66 is
                # vptestmd, F2), U=0, wrong mm (0F, 0F3A,
                # none), wrong opcode (26 is the
                # byte/word pair), R cleared and R'
                # cleared (dest above k7), X cleared
                # (source2 xmm19), legacy prefix or REX
                # before EVEX, and the VEX form.
                for raw in ([0x62, 0xF2, 0x6E, 0x8C, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x88, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x28, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x48, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x18, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x00, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6A, 0x08, 0x27, 0xDB],
                            [0x62, 0xF1, 0x6E, 0x08, 0x27, 0xDB],
                            [0x62, 0xF3, 0x6E, 0x08, 0x27, 0xDB],
                            [0x62, 0xF0, 0x6E, 0x08, 0x27, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x26, 0xDB],
                            [0x62, 0xF2, 0x6E, 0x08, 0xFF, 0xDB],
                            [0x62, 0x72, 0x6E, 0x08, 0x27, 0xDB],
                            [0x62, 0xE2, 0x6E, 0x08, 0x27, 0xDB],
                            [0x62, 0xB2, 0x6E, 0x08, 0x27, 0xDB],
                            [0x66, 0x62, 0xF2, 0x6E, 0x08, 0x27, 0xDB],
                            [0x48, 0x62, 0xF2, 0x6E, 0x08, 0x27, 0xDB],
                            [0xC4, 0xE2, 0x6E, 0x27, 0xDB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (sources above;
            # vptestnmd result 0x3, vptestnmq 0x1).
            with self.subTest(mod=mod.__name__, op="md"):
                m = run(mod, CASES["vptestnmd"], {2: S1, 3: S2},
                        k={3: (1 << 64) - 1})
                self.assertEqual(m.k[3], 0x3)
            with self.subTest(mod=mod.__name__, op="mq"):
                m = run(mod, CASES["vptestnmq"], {2: S1, 3: S2},
                        k={3: (1 << 64) - 1})
                self.assertEqual(m.k[3], 0x1)
            with self.subTest(mod=mod.__name__, op="canon-k1"):
                m = run(mod, CANON, {2: S1, 3: S2},
                        k={1: (1 << 64) - 1})
                self.assertEqual(m.k[1], 0x3)
            with self.subTest(mod=mod.__name__, op="md-masked"):
                m = run(mod, CASES["vptestnmdm"], {2: S1, 3: S2},
                        k={3: OLDK, 4: 0x5})
                self.assertEqual(m.k[3], 0x1)
            with self.subTest(mod=mod.__name__, op="mq-masked"):
                m = run(mod, CASES["vptestnmqm"], {2: S1, 3: S2},
                        k={3: OLDK, 4: 0x2})
                self.assertEqual(m.k[3], 0x0)
            with self.subTest(mod=mod.__name__, op="mask-full"):
                m = run(mod, CASES["vptestnmdm"], {2: S1, 3: S2},
                        k={3: OLDK, 4: 0xFFFF})
                self.assertEqual(m.k[3], 0x3)
                m = run(mod, CASES["vptestnmqm"], {2: S1, 3: S2},
                        k={3: OLDK, 4: 0xFFFF})
                self.assertEqual(m.k[3], 0x1)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vptestnmdm"], {2: S1, 3: S2},
                        k={3: 0x1234, 4: 0})
                self.assertEqual(m.k[3], 0)
                m = run(mod, CASES["vptestnmqm"], {2: S1, 3: S2},
                        k={3: 0x1234, 4: 0})
                self.assertEqual(m.k[3], 0)
            with self.subTest(mod=mod.__name__, op="mem-md-k1"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x08, 0x27, 0x48, 0x01],
                        {2: S1}, {0: 0x1000}, {0x1010: S2},
                        k={1: (1 << 64) - 1})
                self.assertEqual(m.k[1], 0x3)
            with self.subTest(mod=mod.__name__, op="mem-mq-k7k1"):
                m = run(mod, [0x62, 0xF2, 0xEE, 0x09, 0x27, 0x78, 0x01],
                        {2: S1}, {0: 0x1000}, {0x1010: S2},
                        k={7: OLDK, 1: 0x2})
                self.assertEqual(m.k[7], 0x0)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x08, 0x27, 0x48, 0xFF],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0})
                self.assertEqual(m.k[1], 0x3)
            with self.subTest(mod=mod.__name__, op="alias-writemask"):
                # vptestnmd k3{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0x6E, 0x0B, 0x27, 0xDB],
                        {2: S1, 3: S2}, k={3: 0x5})
                self.assertEqual(m.k[3], 0x1)
            with self.subTest(mod=mod.__name__, op="dest-k0"):
                m = run(mod, [0x62, 0xF2, 0x6E, 0x08, 0x27, 0xC3],
                        {2: S1, 3: S2}, k={0: OLDK})
                self.assertEqual(m.k[0], 0x3)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0x62, 0xD2, 0x6E, 0x08, 0x27, 0xDB],
                        {2: S1, 11: S2}, k={3: 0})
                self.assertEqual(m.k[3], 0x3)
                m = run(mod, [0x62, 0xD2, 0x86, 0x08, 0x27, 0xDB],
                        {15: S1, 11: S2}, k={3: 0})
                self.assertEqual(m.k[3], 0x1)


if __name__ == "__main__":
    unittest.main()
