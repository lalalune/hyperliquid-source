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


# vpmulld xmm1{k3}, xmm2, xmm3 (merge/zero);
# vpmullq xmm1{k3}, xmm2, xmm3;
# vpmullq xmm1{k7}{z}, xmm2, [rax+16]
CASES = {"vpmulld": [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0xCB],
         "vpmulldz": [0x62, 0xF2, 0x6D, 0x8B, 0x40, 0xCB],
         "vpmullq": [0x62, 0xF2, 0xED, 0x0B, 0x40, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


A32 = pack(32, [3, -2, 0x10000, 7])
B32 = pack(32, [5, 4, 0x10000, 6])
D32 = pack(32, [111, 222, 333, 444])
A64 = pack(64, [3, -2])
B64 = pack(64, [5, 1 << 32])
D64 = pack(64, [111, 222])
QPROD = (-2 * (1 << 32)) & ((1 << 64) - 1)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASES["vpmulld"])
                self.assertEqual((row.op, row.size, row.a, row.b, row.cc),
                                 ("vpmulld", 6, ("x", 1), ("x", 3),
                                  2 | (3 << 8)))
                row = dec(mod, CASES["vpmulldz"])
                self.assertEqual((row.op, row.cc),
                                 ("vpmulld", 2 | (3 << 8) | (1 << 16)))
                row = dec(mod, CASES["vpmullq"])
                self.assertEqual((row.op, row.cc),
                                 ("vpmullq", 2 | (3 << 8)))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x40, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmullq", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4]),
                                 ("vpmulld", "m", -16))
                # aaa=0 (unmasked, k0 is not a
                # writemask) merge and zeroing,
                # 256-bit, broadcast, cleared
                # V', wrong pp, U=0, wrong mm,
                # wrong opcode, dest above
                # xmm15 (R' cleared), second
                # source above xmm15 (X
                # cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x41, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x40, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x40, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/DQ/VL vectors.
            with self.subTest(mod=mod.__name__, op="d-merge"):
                m = run(mod, CASES["vpmulld"],
                        {1: D32, 2: A32, 3: B32}, k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [15, 222, 0, 444]))
            with self.subTest(mod=mod.__name__, op="d-zero"):
                m = run(mod, CASES["vpmulldz"],
                        {1: D32, 2: A32, 3: B32}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [15, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="q-merge"):
                m = run(mod, CASES["vpmullq"],
                        {1: D64, 2: A64, 3: B64}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [111, QPROD]))
            with self.subTest(mod=mod.__name__, op="q-zero-mem-k7"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x40, 0x48, 0x01],
                        {1: D64, 2: A64}, {0: 0x1000}, {0x1010: B64},
                        k={7: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0, QPROD]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpmulld"],
                        {1: D32, 2: A32, 3: B32}, k={3: 0})
                self.assertEqual(m.xmm[1], D32)
                m = run(mod, CASES["vpmulldz"],
                        {1: D32, 2: A32, 3: B32}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0xD3],
                        {2: A32, 3: B32}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [15, -2, 0, 7]))


if __name__ == "__main__":
    unittest.main()
