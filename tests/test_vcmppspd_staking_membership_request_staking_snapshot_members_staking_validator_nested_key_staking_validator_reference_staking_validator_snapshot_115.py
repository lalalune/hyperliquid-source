import math
import pathlib
import struct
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


# vcmpps/vcmppd k1, xmm2, xmm3, imm8
CASES = {"vcmpps": [0x62, 0xF1, 0x6C, 0x08, 0xC2, 0xCB],
         "vcmppd": [0x62, 0xF1, 0xED, 0x08, 0xC2, 0xCB]}


def packf(lanes):
    return int.from_bytes(struct.pack("<4f", *lanes), "little")


def packd(lanes):
    return int.from_bytes(struct.pack("<2d", *lanes), "little")


# Native AVX512F/VL masks, imm8 0..31.
PS1 = [10, 1, 11, 4, 5, 14, 4, 11, 14, 5, 15, 0, 1, 10, 0, 15,
       10, 1, 11, 4, 5, 14, 4, 11, 14, 5, 15, 0, 1, 10, 0, 15]
PS2 = [5, 10, 15, 0, 10, 5, 0, 15, 5, 10, 15, 0, 10, 5, 0, 15,
       5, 10, 15, 0, 10, 5, 0, 15, 5, 10, 15, 0, 10, 5, 0, 15]
PD1 = [0, 1, 1, 2, 3, 2, 2, 1, 2, 3, 3, 0, 1, 0, 0, 3,
       0, 1, 1, 2, 3, 2, 2, 1, 2, 3, 3, 0, 1, 0, 0, 3]
PD2 = [3, 0, 3, 0, 0, 3, 0, 3, 3, 0, 3, 0, 0, 3, 0, 3,
       3, 0, 3, 0, 0, 3, 0, 3, 3, 0, 3, 0, 0, 3, 0, 3]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw + [0x1F])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw) + 1)
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("x", 3), 2 | (0x1F << 8)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x6C, 0x08, 0xC2, 0x48, 0x01, 0x1F])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 16, 2 | (0x1F << 8)))
                row = dec(mod, [0x62, 0xF1, 0xED, 0x08, 0xC2, 0x48, 0xFF, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", -16, 2 | (1 << 8)))
                row = dec(mod, [0x62, 0xF1, 0x6C, 0x08, 0xC2, 0xFB, 0x07])
                self.assertEqual(row.a, ("k", 7))
                for raw in ([0x62, 0xF1, 0x6C, 0x09, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6C, 0x88, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6C, 0x18, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6C, 0x28, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6D, 0x08, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xEC, 0x08, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF2, 0x6C, 0x08, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6C, 0x00, 0xC2, 0xCB, 0x00],
                            [0x62, 0x71, 0x6C, 0x08, 0xC2, 0xCB, 0x00],
                            [0x62, 0xE1, 0x6C, 0x08, 0xC2, 0xCB, 0x00],
                            [0x62, 0x91, 0x6C, 0x08, 0xC2, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        ps1 = {2: packf([1.0, 2.0, math.nan, -0.0]),
               3: packf([2.0, 2.0, 1.0, 0.0])}
        ps2 = {2: packf([math.inf, -math.inf, 1.5, -1.5]),
               3: packf([math.inf, 0.0, 1.5, 1.5])}
        pd1 = {2: packd([1.0, math.nan]), 3: packd([2.0, 1.0])}
        pd2 = {2: packd([-0.0, math.inf]), 3: packd([0.0, math.inf])}
        for mod in MODS:
            for imm in range(32):
                with self.subTest(mod=mod.__name__, op="vcmpps", imm=imm):
                    m = run(mod, CASES["vcmpps"] + [imm], dict(ps1))
                    self.assertEqual(m.k[1], PS1[imm])
                    m = run(mod, CASES["vcmpps"] + [imm], dict(ps2))
                    self.assertEqual(m.k[1], PS2[imm])
                with self.subTest(mod=mod.__name__, op="vcmppd", imm=imm):
                    m = run(mod, CASES["vcmppd"] + [imm], dict(pd1))
                    self.assertEqual(m.k[1], PD1[imm])
                    m = run(mod, CASES["vcmppd"] + [imm], dict(pd2))
                    self.assertEqual(m.k[1], PD2[imm])
            with self.subTest(mod=mod.__name__, op="imm-high-bits"):
                m = run(mod, CASES["vcmpps"] + [0xE0], dict(ps1))
                self.assertEqual(m.k[1], PS1[0])
                m = run(mod, CASES["vcmppd"] + [0xFF], dict(pd1))
                self.assertEqual(m.k[1], PD1[31])
            with self.subTest(mod=mod.__name__, op="upper-cleared"):
                m = run(mod, CASES["vcmppd"] + [11], dict(pd1),
                        k={1: 0xFFFF})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="k7"):
                m = run(mod, [0x62, 0xF1, 0x6C, 0x08, 0xC2, 0xFB, 0x07],
                        dict(ps1), k={1: 0x5A})
                self.assertEqual((m.k[7], m.k[1]), (PS1[7], 0x5A))
            with self.subTest(mod=mod.__name__, op="mem-ps"):
                m = run(mod, [0x62, 0xF1, 0x6C, 0x08, 0xC2, 0x48, 0x01, 0x1F],
                        {2: ps1[2]}, {0: 0x1000}, {0x1010: ps1[3]})
                self.assertEqual(m.k[1], PS1[31])
            with self.subTest(mod=mod.__name__, op="mem-pd"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x08, 0xC2, 0x48, 0xFF, 0x01],
                        {2: pd1[2]}, {0: 0x1000}, {0x0FF0: pd1[3]})
                self.assertEqual(m.k[1], PD1[1])

if __name__ == "__main__":
    unittest.main()
