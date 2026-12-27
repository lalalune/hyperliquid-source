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


# vpshufb xmm1{k3}, xmm2, xmm3 and {z} / W=1 forms
CASE = [0x62, 0xF2, 0x6D, 0x0B, 0x00, 0xCB]
CASEZ = [0x62, 0xF2, 0x6D, 0x8B, 0x00, 0xCB]
CASEW1 = [0x62, 0xF2, 0xED, 0x0B, 0x00, 0xCB]


def pack(lanes):
    return sum(v << (8 * i) for i, v in enumerate(lanes))


TABLE = pack([0x10 + i for i in range(16)])
IDX = pack([0, 0x80, 0x0F, 0x10] + list(range(4, 16)))
DEST = pack([0xA0 + i for i in range(16)])
SHUF = [0x10, 0, 0x1F, 0x10] + [0x10 + i for i in range(4, 16)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, cc in ((CASE, 2 | (3 << 8)),
                                (CASEZ, 2 | (3 << 8) | (1 << 16)),
                                (CASEW1, 2 | (3 << 8))):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.size), ("vpshufbm", 6))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), cc))
                row = dec(mod, [0x62, 0x52, 0x2D, 0x0F, 0x00, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | (7 << 8)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x00, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 16, 2 | (3 << 8)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x00, 0x48, 0xFF])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", -16, 2 | (1 << 8)))
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0B, 0x00, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x00, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x00, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x00, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        cases = ((CASE, 0x8001, [0x10] + [0xA0 + i for i in range(1, 15)] + [0x1F]),
                 (CASEZ, 0x8001, [0x10] + [0] * 14 + [0x1F]),
                 (CASE, 0, [0xA0 + i for i in range(16)]),
                 (CASEZ, 0, [0] * 16),
                 (CASE, 0xFFFF, SHUF),
                 (CASEZ, 0xFFFF, SHUF),
                 (CASEW1, 0x8001, [0x10] + [0xA0 + i for i in range(1, 15)] + [0x1F]),
                 (CASE, 0x5A5A, [0xA0, 0, 0xA2, 0x10, 0x14, 0xA5, 0x16, 0xA7,
                                 0xA8, 0x19, 0xAA, 0x1B, 0x1C, 0xAD, 0x1E, 0xAF]),
                 (CASEZ, 0x5A5A, [0, 0, 0, 0x10, 0x14, 0, 0x16, 0,
                                  0, 0x19, 0, 0x1B, 0x1C, 0, 0x1E, 0]))
        for mod in MODS:
            for raw, mask, exp in cases:
                with self.subTest(mod=mod.__name__, mask=hex(mask), z=raw[3] >> 7):
                    m = run(mod, raw, {1: DEST, 2: TABLE, 3: IDX}, k={3: mask})
                    self.assertEqual(m.xmm[1], pack(exp))
            with self.subTest(mod=mod.__name__, op="mem-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x00, 0x48, 0x01],
                        {1: DEST, 2: TABLE}, {0: 0x1000}, {0x1010: IDX},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(SHUF))
            with self.subTest(mod=mod.__name__, op="alias-table"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x00, 0xD3],
                        {2: TABLE, 3: IDX}, k={3: 0x8001})
                self.assertEqual(m.xmm[2],
                                 pack([0x10] + [0x10 + i for i in range(1, 15)]
                                      + [0x1F]))


if __name__ == "__main__":
    unittest.main()

