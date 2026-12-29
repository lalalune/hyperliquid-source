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


# vpmovm2b xmm1, k2 (W=0) / vpmovm2w xmm1, k2 (W=1)
CASES = {"vpmovm2b": [0x62, 0xF2, 0x7E, 0x08, 0x28, 0xCA],
         "vpmovm2w": [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xCA]}

# Native vectors: k=0xffffa5a5 expands per byte,
# k=0xffffffcc per word (high source bits ignored)
KVAL = {"vpmovm2b": 0xFFFFA5A5, "vpmovm2w": 0xFFFFFFCC}
RESULT_BYTES = {
    "vpmovm2b": [0xFF, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0xFF,
                 0xFF, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0xFF],
    "vpmovm2w": [0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
                 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]}
RESULT = {name: sum(b << (8 * i) for i, b in enumerate(bs))
          for name, bs in RESULT_BYTES.items()}
OLDXMM = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.width),
                                     (("x", 1), ("k", 2), 16))
            with self.subTest(mod=mod.__name__):
                # vpmovm2b xmm15, k7 / vpmovm2w xmm0, k0
                row = dec(mod, [0x62, 0x72, 0x7E, 0x08, 0x28, 0xFF])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovm2b", ("x", 15), ("k", 7)))
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xC0])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovm2w", ("x", 0), ("k", 0)))
                # EVEX.X=0 and EVEX.B=0 are ignored
                # for the k source (native-verified)
                for p0 in (0xB2, 0xD2):
                    row = dec(mod, [0x62, p0, 0x7E, 0x08, 0x28, 0xCA])
                    self.assertEqual((row.op, row.a, row.b),
                                     ("vpmovm2b", ("x", 1), ("k", 2)))
                # L'L=01/10/11, aaa=1, z, EVEX.b,
                # pp none/66/F2, m-mmmm 0F/0F3A,
                # vvvv != 1111, V'=0, R'=0 (xmm16+),
                # memory r/m, opcode 29 (vpmovb2m),
                # legacy/REX prefix before EVEX.
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x68, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x09, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x28, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x76, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x28, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x28, 0x09],
                            [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x28, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLDXMM}, k={2: KVAL[name]})
                    self.assertEqual(m.xmm[1], RESULT[name])
                    self.assertEqual(m.k[2], KVAL[name])
            with self.subTest(mod=mod.__name__, op="xmm15-k7"):
                m = run(mod, [0x62, 0x72, 0x7E, 0x08, 0x28, 0xFF],
                        {15: OLDXMM}, k={7: 0x8001})
                self.assertEqual(m.xmm[15],
                                 0xFF | (0xFF << (15 * 8)))
            with self.subTest(mod=mod.__name__, op="zero-k"):
                m = run(mod, CASES["vpmovm2b"], {1: OLDXMM},
                        k={2: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="ones-k"):
                m = run(mod, CASES["vpmovm2w"], {1: 0},
                        k={2: (1 << 64) - 1})
                self.assertEqual(m.xmm[1], OLDXMM)
            with self.subTest(mod=mod.__name__, op="x-b-ignored"):
                for p0 in (0xB2, 0xD2):
                    m = run(mod, [0x62, p0, 0x7E, 0x08, 0x28, 0xCA],
                            {1: OLDXMM}, k={2: 1})
                    self.assertEqual(m.xmm[1], 0xFF)


if __name__ == "__main__":
    unittest.main()
