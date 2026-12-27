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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vaesimc xmm1, xmm2 encoding (3-byte VEX, 66 0F38 DB)
ENC = [0xC4, 0xE2, 0x79, 0xDB, 0xCA]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, ENC)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vaesimc", ("x", 1), ("x", 2), 5, 16))
                # VEX.W=1 ignored (WIG, native-verified)
                row = dec(mod, [0xC4, 0xE2, 0xF9, 0xDB, 0xCA])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vaesimc", ("x", 1), ("x", 2)))
                # vaesimc xmm11, xmm9 (VEX.R/VEX.B)
                row = dec(mod, [0xC4, 0x42, 0x79, 0xDB, 0xD9])
                self.assertEqual((row.a, row.b, row.size),
                                 (("x", 11), ("x", 9), 5))
                # vaesimc xmm1, [rax+16] (mem128, disp8 unscaled)
                row = dec(mod, [0xC4, 0xE2, 0x79, 0xDB, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.size),
                                 ("vaesimc", ("x", 1), "m", 16, 6))
                # L=1, pp none/F3/F2, m-mmmm 0F (vpand)/0F3A/none,
                # VEX.vvvv != 1111, legacy aesimc, legacy prefix
                # or REX before VEX, and EVEX are rejected
                # (native #UD except m-mmmm=0F, which is vpand).
                for raw in ([0xC4, 0xE2, 0x7D, 0xDB, 0xCA],
                            [0xC4, 0xE2, 0x78, 0xDB, 0xCA],
                            [0xC4, 0xE2, 0x7A, 0xDB, 0xCA],
                            [0xC4, 0xE2, 0x7B, 0xDB, 0xCA],
                            [0xC4, 0xE1, 0x79, 0xDB, 0xCA],
                            [0xC4, 0xE3, 0x79, 0xDB, 0xCA],
                            [0xC4, 0xE0, 0x79, 0xDB, 0xCA],
                            [0xC4, 0xE2, 0x71, 0xDB, 0xCA],
                            [0x66, 0x0F, 0x38, 0xDB, 0xCA],
                            [0x66, 0xC4, 0xE2, 0x79, 0xDB, 0xCA],
                            [0x48, 0xC4, 0xE2, 0x79, 0xDB, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0xDB, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors (source -> inverse MixColumns result),
        # verified against _mm_aesimc_si128 on 2000 vectors.
        cases = [
            (0, 0),
            ((1 << 128) - 1, (1 << 128) - 1),
            (1, 0x0B0D090E),
            (0x100, 0x0D090E0B),
            (0x0102030405060708090A0B0C0D0E0F10,
             0x27382D367B5461422F30253EC38CF9AA),
            (0x00112233445566778899AABBCCDDEEFF,
             0xEEBBCC99AAFF88DD6633441122770055),
        ]
        for mod in MODS:
            for source, expected in cases:
                with self.subTest(mod=mod.__name__, source=hex(source)):
                    m = run(mod, ENC, {1: 0xDEAD, 2: source})
                    self.assertEqual(m.xmm[1], expected)
                    self.assertEqual(m.xmm[2], source)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vaesimc xmm2, xmm2: source read before dest write
                m = run(mod, [0xC4, 0xE2, 0x79, 0xDB, 0xD2],
                        {2: 1})
                self.assertEqual(m.xmm[2], 0x0B0D090E)
            with self.subTest(mod=mod.__name__, op="mem-src"):
                # vaesimc xmm1, [rbx+16]
                m = run(mod, [0xC4, 0xE2, 0x79, 0xDB, 0x4B, 0x10],
                        {}, {3: 0x1000},
                        {0x1010: 0x0102030405060708090A0B0C0D0E0F10})
                self.assertEqual(m.xmm[1],
                                 0x27382D367B5461422F30253EC38CF9AA)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0x79, 0xDB, 0xD9],
                        {11: 0, 9: 1})
                self.assertEqual(m.xmm[11], 0x0B0D090E)
                self.assertEqual(m.xmm[9], 1)


if __name__ == "__main__":
    unittest.main()
