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


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, k=None):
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
    machine.step(dec(mod, raw))
    return machine


# vpmovm2b xmm2, k1 (W=0); vpmovm2w xmm2, k1 (W=1)
CASES = {"vpmovm2b": [0x62, 0xF2, 0x7E, 0x08, 0x28, 0xD1],
         "vpmovm2w": [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xD1]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b), (("x", 2), ("k", 1)))
            with self.subTest(mod=mod.__name__):
                # xmm15 dest (R cleared), k7 source
                row = dec(mod, [0x62, 0x72, 0x7E, 0x08, 0x28, 0xFF])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovm2b", ("x", 15), ("k", 7)))
                # xmm0 dest, k0 source, W=1
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xC0])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovm2w", ("x", 0), ("k", 0)))
                # EVEX.X / EVEX.B are ignored for
                # the k source natively: clearing
                # either still decodes to k1.
                for raw in ([0x62, 0xB2, 0x7E, 0x08, 0x28, 0xD1],
                            [0x62, 0xD2, 0x7E, 0x08, 0x28, 0xD1],
                            [0x62, 0x92, 0x7E, 0x08, 0x28, 0xD1]):
                    row = dec(mod, raw)
                    self.assertEqual((row.a, row.b), (("x", 2), ("k", 1)))
                # Rejected (native #UD unless
                # noted): writemask aaa=3, z=1,
                # 256-bit, 512-bit, broadcast,
                # vvvv != 1111, V' cleared, wrong
                # pp (none/66/F2), U=0, wrong mm
                # (0F/0F3A/none), wrong opcode
                # (29 is vpmovb2m, 38 is
                # vpmovm2d), memory r/m (mod != 3),
                # dest above xmm15 (R' cleared,
                # emulator limit).
                for raw in ([0x62, 0xF2, 0x7E, 0x0B, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x28, 0xD1],
                            [0x62, 0xF2, 0x06, 0x08, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x28, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x28, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x28, 0xD1],
                            [0x62, 0xF0, 0x7E, 0x08, 0x28, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x38, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x28, 0x11],
                            [0x62, 0xE2, 0x7E, 0x08, 0x28, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified: k=0x800a gives
            # 0xff bytes at lanes 1, 3, 15.
            with self.subTest(mod=mod.__name__, op="m2b"):
                m = run(mod, CASES["vpmovm2b"], {2: (1 << 128) - 1},
                        k={1: 0x800A})
                self.assertEqual(m.xmm[2],
                                 0xFF << 8 | 0xFF << 24 | 0xFF << 120)
            # k=0x83 gives 0xffff words at
            # lanes 0, 1, 7.
            with self.subTest(mod=mod.__name__, op="m2w"):
                m = run(mod, CASES["vpmovm2w"], {2: (1 << 128) - 1},
                        k={1: 0x83})
                self.assertEqual(m.xmm[2],
                                 0xFFFFFFFF | 0xFFFF << 112)
            with self.subTest(mod=mod.__name__, op="all"):
                m = run(mod, CASES["vpmovm2b"], {}, k={1: 0xFFFF})
                self.assertEqual(m.xmm[2], (1 << 128) - 1)
                m = run(mod, CASES["vpmovm2w"], {}, k={1: 0xFF})
                self.assertEqual(m.xmm[2], (1 << 128) - 1)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpmovm2b"], {2: (1 << 128) - 1},
                        k={1: 0})
                self.assertEqual(m.xmm[2], 0)
                m = run(mod, CASES["vpmovm2w"], {2: (1 << 128) - 1},
                        k={1: 0xFF00})
                self.assertEqual(m.xmm[2], 0)
            with self.subTest(mod=mod.__name__, op="xmm15-k7"):
                m = run(mod, [0x62, 0x72, 0x7E, 0x08, 0x28, 0xFF],
                        {}, k={7: 0x00FF})
                self.assertEqual(m.xmm[15], (1 << 64) - 1)
            with self.subTest(mod=mod.__name__, op="xmm0-k0"):
                m = run(mod, [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xC0],
                        {}, k={0: 0x83})
                self.assertEqual(m.xmm[0],
                                 0xFFFFFFFF | 0xFFFF << 112)


if __name__ == "__main__":
    unittest.main()
