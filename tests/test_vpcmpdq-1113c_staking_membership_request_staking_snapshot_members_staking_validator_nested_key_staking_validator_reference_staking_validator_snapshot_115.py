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


# vpcmpd/q/ud/uq k1{k3}, xmm2, xmm3, imm8
CASES = {"vpcmpd": [0x62, 0xF3, 0x6D, 0x0B, 0x1F, 0xCB, 0x00],
         "vpcmpq": [0x62, 0xF3, 0xED, 0x0B, 0x1F, 0xCB, 0x01],
         "vpcmpud": [0x62, 0xF3, 0x6D, 0x0B, 0x1E, 0xCB, 0x01],
         "vpcmpuq": [0x62, 0xF3, 0xED, 0x0B, 0x1E, 0xCB, 0x06]}
IMMS = {"vpcmpd": 0, "vpcmpq": 1, "vpcmpud": 1, "vpcmpuq": 6}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


A_D = pack(32, [0xFFFFFFFF, 5, 5, 0x7FFFFFFF])
B_D = pack(32, [1, 5, 6, 0x80000000])
A_Q = pack(64, [0xFFFFFFFFFFFFFFFF, 5])
B_Q = pack(64, [1, 5])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("x", 3),
                                      2 | (3 << 8) | (IMMS[name] << 16)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x1F, 0x48, 0x01, 0x02])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vpcmpd", ("k", 1), "m", 16,
                                  2 | (3 << 8) | (2 << 16)))
                # aaa=0 (unmasked, separate form), 256-bit,
                # broadcast, z set, V' cleared, wrong pp,
                # U=0, wrong mm, R cleared, R' cleared,
                # second source above xmm15 (X cleared),
                # predicate above 7, wrong opcode.
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x2B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x1B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x8B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x03, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6E, 0x0B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x69, 0x0B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x1F, 0xCB, 0x00],
                            [0x62, 0x73, 0x6D, 0x0B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xE3, 0x6D, 0x0B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xB3, 0x6D, 0x0B, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x1F, 0xCB, 0x08],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x1D, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors, writemask k3=0xa,
            # old dest k1=0xf (not preserved outside mask).
            with self.subTest(mod=mod.__name__, op="vpcmpd-eq"):
                m = run(mod, CASES["vpcmpd"], {2: A_D, 3: B_D},
                        k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x2)
            with self.subTest(mod=mod.__name__, op="vpcmpud-lt"):
                m = run(mod, CASES["vpcmpud"], {2: A_D, 3: B_D},
                        k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x8)
            with self.subTest(mod=mod.__name__, op="vpcmpq-lt"):
                m = run(mod, CASES["vpcmpq"], {2: A_Q, 3: B_Q},
                        k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x0)
            with self.subTest(mod=mod.__name__, op="vpcmpuq-gt"):
                m = run(mod, CASES["vpcmpuq"], {2: A_Q, 3: B_Q},
                        k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x0)
            with self.subTest(mod=mod.__name__, op="predicates"):
                # Signed dword predicate sweep 0-7, native:
                # eq, lt, le, false, ne, nlt, nle, true.
                for imm, want in enumerate([2, 0, 2, 0, 8, 0xA, 8, 0xA]):
                    raw = CASES["vpcmpd"][:-1] + [imm]
                    m = run(mod, raw, {2: A_D, 3: B_D}, k={1: 0xF, 3: 0xA})
                    self.assertEqual(m.k[1], want)
                # Unsigned gt and signed gt differ natively.
                raw = [0x62, 0xF3, 0x6D, 0x0B, 0x1F, 0xCB, 0x06]
                m = run(mod, raw, {2: A_D, 3: B_D}, k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x8)
                raw[4] = 0x1E
                m = run(mod, raw, {2: A_D, 3: B_D}, k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x0)
                # Qword eq with mask bit1 set.
                raw = [0x62, 0xF3, 0xED, 0x0B, 0x1F, 0xCB, 0x00]
                m = run(mod, raw, {2: A_Q, 3: B_Q}, k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x2)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x1F, 0x48, 0x01, 0x02],
                        {2: A_D}, {0: 0x1000}, {0x1010: B_D},
                        k={1: 0xF, 3: 0xA})
                self.assertEqual(m.k[1], 0x2)
            with self.subTest(mod=mod.__name__, op="alias-mask"):
                # Dest k3 is also the writemask, predicate true.
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x1F, 0xDB, 0x07],
                        {2: A_D, 3: B_D}, k={3: 0xA})
                self.assertEqual(m.k[3], 0xA)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpcmpd"], {2: A_D, 3: B_D},
                        k={1: 0xF, 3: 0})
                self.assertEqual(m.k[1], 0)


if __name__ == "__main__":
    unittest.main()
