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


# vpermb xmm1{k3}, xmm2, xmm3 / {z}
CASES = {"vpermb": [0x62, 0xF2, 0x6D, 0x0B, 0x8D, 0xCB],
         "vpermbz": [0x62, 0xF2, 0x6D, 0x8B, 0x8D, 0xCB]}


def packb(lanes):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(lanes))


OLD = packb([0xA0 + i for i in range(16)])
IDX = packb([0, 15, 16, 31, 255, 1, 2, 3,
             14, 13, 12, 11, 10, 9, 8, 7])
S2 = packb([0x80 + i for i in range(16)])
MASK = 0x5A3C
MERGE = packb([0xA0, 0xA1, 0x80, 0x8F, 0x8F, 0x81,
               0xA6, 0xA7, 0xA8, 0x8D, 0xAA, 0x8B,
               0x8A, 0xAD, 0x88, 0xAF])
ZERO = packb([0, 0, 0x80, 0x8F, 0x8F, 0x81, 0, 0,
              0, 0x8D, 0, 0x8B, 0x8A, 0, 0x88, 0])
FULL = packb([0x80, 0x8F, 0x80, 0x8F, 0x8F, 0x81,
              0x82, 0x83, 0x8E, 0x8D, 0x8C, 0x8B,
              0x8A, 0x89, 0x88, 0x87])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpermb")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x8D, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpermb", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x8D, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermb", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared (index
                # xmm18), wrong pp (none, F3, F2),
                # U=0, W=1 (vpermw), wrong mm
                # (0F, 0F3A, none), wrong opcode,
                # dest above xmm15 (R' cleared),
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x8D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (mask 0x5a3c,
            # old bytes a0..af, index bytes
            # 0,15,16,31,255,1,2,3,14..7, source
            # bytes 80..8f; index low 4 bits select).
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpermb"], {1: OLD, 2: IDX, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpermbz"], {1: OLD, 2: IDX, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpermb"], {1: OLD, 2: IDX, 3: S2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x8D, 0x48, 0x01],
                        {1: OLD, 2: IDX}, {0: 0x1000}, {0x1010: S2}, k={7: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x8D, 0x48, 0xFF],
                        {1: OLD, 2: IDX}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="alias-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x8D, 0xD3],
                        {2: IDX, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[2], packb(
                    [0x00, 0x0F, 0x80, 0x8F, 0x8F, 0x81, 0x02, 0x03,
                     0x0E, 0x8D, 0x0C, 0x8B, 0x8A, 0x09, 0x88, 0x07]))
            with self.subTest(mod=mod.__name__, op="alias-source"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x8D, 0xDB],
                        {2: IDX, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[3], packb(
                    [0x80, 0x81, 0x80, 0x8F, 0x8F, 0x81, 0x86, 0x87,
                     0x88, 0x8D, 0x8A, 0x8B, 0x8A, 0x8D, 0x88, 0x8F]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpermb"], {1: OLD, 2: IDX, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpermbz"], {1: OLD, 2: IDX, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
