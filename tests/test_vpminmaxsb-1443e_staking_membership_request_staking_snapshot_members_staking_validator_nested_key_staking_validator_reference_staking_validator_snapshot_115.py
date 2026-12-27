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


# vpminsb/vpmaxsb xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpminsb": [0x62, 0xF2, 0x6D, 0x0B, 0x38, 0xCB],
         "vpminsbz": [0x62, 0xF2, 0x6D, 0x8B, 0x38, 0xCB],
         "vpmaxsb": [0x62, 0xF2, 0x6D, 0x0B, 0x3C, 0xCB],
         "vpmaxsbz": [0x62, 0xF2, 0x6D, 0x8B, 0x3C, 0xCB]}


def packb(bs):
    return sum((b & 0xFF) << (8 * i) for i, b in enumerate(bs))


OLD = packb([0xA0] * 16)
# Native vectors (signed bytes):
SRC1 = packb([-128, -5, 0, 5, 127, -1, 1, -64,
              64, 100, -100, 42, -42, 10, -10, 127])
SRC2 = packb([-127, -6, -1, 4, 126, 0, 2, -65,
              63, 101, -99, -42, 42, -10, 10, -128])
MINFULL = packb([-128, -6, -1, 4, 126, -1, 1, -65,
                 63, 100, -100, -42, -42, -10, -10, -128])
MAXFULL = packb([-127, -5, 0, 5, 127, 0, 2, -64,
                 64, 101, -99, 42, 42, 10, 10, 127])
# mask 0x5A5A native: merging (old 0xA0) / zeroing
MINMERGE = packb([0xA0, -6, 0xA0, 4, 126, 0xA0, 1, 0xA0,
                  0xA0, 100, 0xA0, -42, -42, 0xA0, -10, 0xA0])
MINZERO = packb([0, -6, 0, 4, 126, 0, 1, 0,
                 0, 100, 0, -42, -42, 0, -10, 0])
MAXMERGE = packb([0xA0, -5, 0xA0, 5, 127, 0xA0, 2, 0xA0,
                  0xA0, 101, 0xA0, 42, 42, 0xA0, 10, 0xA0])
MAXZERO = packb([0, -5, 0, 5, 127, 0, 2, 0,
                 0, 101, 0, 42, 42, 0, 10, 0])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x3C, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaxsb", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x38, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpminsb", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # W=1, U=0, wrong mm (0F, 0F3A,
                # none), wrong opcode, dest above
                # xmm15 (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x38, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x38, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x3C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x38, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x38, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x38, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x3C, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x38, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x38, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x3C, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x38, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x38, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x3C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, full, merge, zero in (
                    ("vpminsb", MINFULL, MINMERGE, MINZERO),
                    ("vpmaxsb", MAXFULL, MAXMERGE, MAXZERO)):
                with self.subTest(mod=mod.__name__, op=name + "full"):
                    m = run(mod, CASES[name], {1: OLD, 2: SRC1, 3: SRC2},
                            k={3: 0xFFFF})
                    self.assertEqual(m.xmm[1], full)
                with self.subTest(mod=mod.__name__, op=name + "merge"):
                    m = run(mod, CASES[name], {1: OLD, 2: SRC1, 3: SRC2},
                            k={3: 0x5A5A})
                    self.assertEqual(m.xmm[1], merge)
                with self.subTest(mod=mod.__name__, op=name + "zero"):
                    m = run(mod, CASES[name + "z"],
                            {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5A5A})
                    self.assertEqual(m.xmm[1], zero)
                with self.subTest(mod=mod.__name__, op=name + "mask0"):
                    m = run(mod, CASES[name], {1: OLD, 2: SRC1, 3: SRC2},
                            k={3: 0})
                    self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x3C, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5A5A})
                self.assertEqual(m.xmm[1], MAXZERO)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x38, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], MINFULL)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                # dest xmm3, mask low byte only:
                # min(-128, -127) = -128
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x38, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x0001})
                self.assertEqual(m.xmm[3] & 0xFF, 0x80)
                self.assertEqual(m.xmm[3] >> 8, SRC2 >> 8)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                # dest xmm2, mask top byte only:
                # max(127, -128) = 127
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x3C, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x8000})
                self.assertEqual(m.xmm[2] >> 120, 127)
                self.assertEqual(m.xmm[2] & ((1 << 120) - 1),
                                 SRC1 & ((1 << 120) - 1))


if __name__ == "__main__":
    unittest.main()
