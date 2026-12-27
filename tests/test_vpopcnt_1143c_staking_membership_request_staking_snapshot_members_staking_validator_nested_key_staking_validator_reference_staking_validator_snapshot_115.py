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


# vpopcntd/vpopcntq xmm1{k3}[{z}], xmm2
CASES = {"vpopcntd": [0x62, 0xF2, 0x7D, 0x0B, 0x55, 0xCA],
         "vpopcntdz": [0x62, 0xF2, 0x7D, 0x8B, 0x55, 0xCA],
         "vpopcntq": [0x62, 0xF2, 0xFD, 0x0B, 0x55, 0xCA],
         "vpopcntqz": [0x62, 0xF2, 0xFD, 0x8B, 0x55, 0xCA]}
CCS = {"vpopcntd": 3, "vpopcntdz": 3 | (1 << 8),
       "vpopcntq": 3, "vpopcntqz": 3 | (1 << 8)}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


SRC_D = pack(32, [0xFFFFFFFF, 0x0F0F0F0F, 0x80000000, 0])
OLD_D = pack(32, [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])
SRC_Q = pack(64, [0xFFFFFFFFFFFFFFFF, 0x8000000000000001])
OLD_Q = pack(64, [0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 2), CCS[name]))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x0B, 0x55, 0x48, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vpopcntd", ("x", 1), "m", 16, 3))
                # Extended dest xmm9, source xmm10, mask k7.
                row = dec(mod, [0x62, 0x52, 0xFD, 0x0F, 0x55, 0xCA])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpopcntq", ("x", 9), ("x", 10), 7))
                # aaa=0 (unmasked, separate form), 256-bit,
                # 512-bit, broadcast, V' cleared, wrong pp,
                # U=0, vvvv!=1111, wrong mm, R' cleared,
                # reserved bits set, wrong opcode.
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x55, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x2B, 0x55, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4B, 0x55, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1B, 0x55, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x03, 0x55, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x0B, 0x55, 0xCA],
                            [0x62, 0xF2, 0x79, 0x0B, 0x55, 0xCA],
                            [0x62, 0xF2, 0x75, 0x0B, 0x55, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0B, 0x55, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0B, 0x55, 0xCA],
                            [0x62, 0xF6, 0x7D, 0x0B, 0x55, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x56, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512VPOPCNTDQ vectors.
            with self.subTest(mod=mod.__name__, op="d-merge"):
                m = run(mod, CASES["vpopcntd"],
                        {1: OLD_D, 2: SRC_D}, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(
                    32, [0xAAAAAAAA, 16, 0xCCCCCCCC, 0]))
            with self.subTest(mod=mod.__name__, op="d-zero"):
                m = run(mod, CASES["vpopcntdz"],
                        {1: OLD_D, 2: SRC_D}, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(32, [0, 16, 0, 0]))
            with self.subTest(mod=mod.__name__, op="q-merge"):
                m = run(mod, CASES["vpopcntq"],
                        {1: OLD_Q, 2: SRC_Q}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(
                    64, [0xAAAAAAAAAAAAAAAA, 2]))
            with self.subTest(mod=mod.__name__, op="q-zero"):
                m = run(mod, CASES["vpopcntqz"],
                        {1: OLD_Q, 2: SRC_Q}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0, 2]))
            with self.subTest(mod=mod.__name__, op="q-full"):
                m = run(mod, CASES["vpopcntq"],
                        {1: OLD_Q, 2: SRC_Q}, k={3: 0x3})
                self.assertEqual(m.xmm[1], pack(64, [64, 2]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpopcntd"],
                        {1: OLD_D, 2: SRC_D}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD_D)
                m = run(mod, CASES["vpopcntdz"],
                        {1: OLD_D, 2: SRC_D}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0B, 0x55, 0x48, 0x01],
                        {1: OLD_D}, {0: 0x1000}, {0x1010: SRC_D},
                        k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(
                    32, [0xAAAAAAAA, 16, 0xCCCCCCCC, 0]))
            with self.subTest(mod=mod.__name__, op="alias-src"):
                # Dest xmm2 is also the source, merging.
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0B, 0x55, 0xD2],
                        {2: SRC_D}, k={3: 0xA})
                self.assertEqual(m.xmm[2], pack(
                    32, [0xFFFFFFFF, 16, 0x80000000, 0]))


if __name__ == "__main__":
    unittest.main()
