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


# vpermilps/pd xmm1{k3}, xmm2, imm8 and {z} forms
CASES = {"vpermilps": [0x62, 0xF3, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
         "vpermilpd": [0x62, 0xF3, 0xFD, 0x0B, 0x05, 0xCA, 0x01],
         "vpermilpsz": [0x62, 0xF3, 0x7D, 0x8B, 0x04, 0xCA, 0x1B],
         "vpermilpdz": [0x62, 0xF3, 0xFD, 0x8B, 0x05, 0xCA, 0x01]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


SRC_PS = pack(32, [0xAA, 0xBB, 0xCC, 0xDD])
OLD_PS = pack(32, [0x55] * 4)
SRC_PD = pack(64, [1, 2])
OLD_PD = pack(64, [9, 9])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    imm = 0x01 if "pd" in name else 0x1B
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 2), imm | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                # vpermilpd xmm1{k7}{z}, [rax+16]{1to2}, 2
                row = dec(mod, [0x62, 0xF3, 0xFD, 0x9F, 0x05, 0x48, 0x02, 0x02])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermilpd", "m", 16,
                                  2 | (7 << 8) | (1 << 16) | (1 << 17)))
                # vpermilps xmm1{k1}, [rax-16]{1to4}, 0xe4
                row = dec(mod, [0x62, 0xF3, 0x7D, 0x19, 0x04, 0x48, 0xFC, 0xE4])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermilps", "m", -16,
                                  0xE4 | (1 << 8) | (1 << 17)))
                # aaa=0 unmasked, 256-bit, vvvv!=1111,
                # V' cleared, wrong pp, wrong mm,
                # W/opcode mismatch, broadcast reg,
                # dest above xmm15 (R' cleared),
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF3, 0x7D, 0x08, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x2B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x75, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x03, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7E, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0xFD, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x1B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xE3, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xB3, 0x7D, 0x0B, 0x04, 0xCA, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors.
            with self.subTest(mod=mod.__name__, op="ps-merge"):
                m = run(mod, CASES["vpermilps"], {1: OLD_PS, 2: SRC_PS},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0xDD, 0x55, 0xBB, 0x55]))
            with self.subTest(mod=mod.__name__, op="ps-zero"):
                m = run(mod, CASES["vpermilpsz"], {1: OLD_PS, 2: SRC_PS},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0xDD, 0, 0xBB, 0]))
            with self.subTest(mod=mod.__name__, op="pd-merge"):
                m = run(mod, CASES["vpermilpd"], {1: OLD_PD, 2: SRC_PD},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1], pack(64, [2, 9]))
            with self.subTest(mod=mod.__name__, op="pd-zero"):
                m = run(mod, CASES["vpermilpdz"], {1: OLD_PD, 2: SRC_PD},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1], pack(64, [2, 1]))
            with self.subTest(mod=mod.__name__, op="pd-bcast-mem"):
                m = run(mod, [0x62, 0xF3, 0xFD, 0x9F, 0x05, 0x48, 0x02, 0x02],
                        {1: OLD_PD}, {0: 0x1000}, {0x1010: 7}, k={7: 0x3})
                self.assertEqual(m.xmm[1], pack(64, [7, 7]))
            with self.subTest(mod=mod.__name__, op="ps-bcast-mem"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x19, 0x04, 0x48, 0xFC, 0xE4],
                        {1: OLD_PS}, {0: 0x1000}, {0x0FF0: 0x77}, k={1: 0xF})
                self.assertEqual(m.xmm[1], pack(32, [0x77] * 4))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x0B, 0x04, 0xD2, 0x1B],
                        {2: SRC_PS}, k={3: 0xF})
                self.assertEqual(m.xmm[2], pack(32, [0xDD, 0xCC, 0xBB, 0xAA]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpermilps"], {1: OLD_PS, 2: SRC_PS},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD_PS)


if __name__ == "__main__":
    unittest.main()
