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


# vpblendm* xmm1{k3}, xmm2, xmm3; mb aaa=0 form
CASES = {"vpblendmb": [0x62, 0xF2, 0x6D, 0x0B, 0x66, 0xCB],
         "vpblendmw": [0x62, 0xF2, 0xED, 0x0B, 0x66, 0xCB],
         "vpblendmd": [0x62, 0xF2, 0x6D, 0x0B, 0x64, 0xCB],
         "vpblendmq": [0x62, 0xF2, 0xED, 0x0B, 0x64, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


A = pack(8, [0xA0 + i for i in range(16)])
B = pack(8, [0x50 + i for i in range(16)])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2 | (3 << 8)))
            with self.subTest(mod=mod.__name__):
                # aaa=0 valid: all-ones blend mask.
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x66, 0xCB])
                self.assertEqual((row.op, row.cc), ("vpblendmb", 2))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x0F, 0x64, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpblendmd", "m", 16, 2 | (7 << 8)))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x0F, 0x64, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpblendmq", "m", -16, 2 | (7 << 8)))
                # z=1 (no zeroing form), 256-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm, wrong opcode,
                # dest above xmm15 (R' cleared),
                # second source above xmm15
                # (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x8B, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x66, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x66, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x65, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x66, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x66, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/F/VL vectors: A in
            # xmm2 (first), B in xmm3 (second);
            # a set mask bit selects B.
            with self.subTest(mod=mod.__name__, op="vpblendmb"):
                m = run(mod, CASES["vpblendmb"], {2: A, 3: B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0x50] + [0xA0 + i
                                                    for i in range(1, 15)]
                                      + [0x5F]))
            with self.subTest(mod=mod.__name__, op="vpblendmw"):
                m = run(mod, CASES["vpblendmw"], {2: A, 3: B},
                        k={3: 0x05})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0x50, 0x51, 0xA2, 0xA3,
                                          0x54, 0x55]
                                      + [0xA0 + i for i in range(6, 16)]))
            with self.subTest(mod=mod.__name__, op="vpblendmd"):
                m = run(mod, CASES["vpblendmd"], {2: A, 3: B},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0x50, 0x51, 0x52, 0x53,
                                          0xA4, 0xA5, 0xA6, 0xA7,
                                          0x58, 0x59, 0x5A, 0x5B,
                                          0xAC, 0xAD, 0xAE, 0xAF]))
            with self.subTest(mod=mod.__name__, op="vpblendmq"):
                m = run(mod, CASES["vpblendmq"], {2: A, 3: B},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0x50 + i for i in range(8)]
                                      + [0xA0 + i for i in range(8, 16)]))
            with self.subTest(mod=mod.__name__, op="aaa0"):
                # aaa=0: all lanes from second
                # source, k0 value irrelevant.
                for k0 in (0, 0x00FF, 0xFFFF):
                    m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x66, 0xCB],
                            {2: A, 3: B}, k={0: k0})
                    self.assertEqual(m.xmm[1], B)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpblendmb"], {2: A, 3: B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], A)
            with self.subTest(mod=mod.__name__, op="mem-md-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0F, 0x64, 0x48, 0x01],
                        {2: A}, {0: 0x1000}, {0x1010: B},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0x50, 0x51, 0x52, 0x53,
                                          0xA4, 0xA5, 0xA6, 0xA7,
                                          0x58, 0x59, 0x5A, 0x5B,
                                          0xAC, 0xAD, 0xAE, 0xAF]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x66, 0xD3],
                        {2: A, 3: B}, k={3: 0x8001})
                self.assertEqual(m.xmm[2],
                                 pack(8, [0x50] + [0xA0 + i
                                                    for i in range(1, 15)]
                                      + [0x5F]))


if __name__ == "__main__":
    unittest.main()
