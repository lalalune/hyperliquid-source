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


# vpmovb2m k1, xmm2 (W=0) / vpmovw2m k1, xmm2 (W=1)
CASES = {"vpmovb2m": [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
         "vpmovw2m": [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCA]}

# Native source bytes; sign bits give b=0xa5a5, w=0xcc
SRC_BYTES = [0x80, 0x7F, 0xFF, 0x01, 0x00, 0x81, 0x40, 0xC0,
             0xFE, 0x02, 0x90, 0x10, 0x00, 0x80, 0x7F, 0xFF]
SRC = sum(b << (8 * i) for i, b in enumerate(SRC_BYTES))
RESULT = {"vpmovb2m": 0xA5A5, "vpmovw2m": 0xCC}
OLDK = 0xAAAAAAAAAAAAAAAA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.width),
                                     (("k", 1), ("x", 2), 16))
            with self.subTest(mod=mod.__name__):
                # vpmovb2m k7, xmm15 / vpmovw2m k0, xmm0
                row = dec(mod, [0x62, 0xD2, 0x7E, 0x08, 0x29, 0xFF])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovb2m", ("k", 7), ("x", 15)))
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xC0])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovw2m", ("k", 0), ("x", 0)))
                # L'L=01/10 (ymm/zmm unsupported),
                # aaa=1, z, EVEX.b, pp none/F3/F2,
                # m-mmmm 0F/0F3A, vvvv != 1111,
                # V'=0, R=0, R'=0, X=0 (xmm16+),
                # memory r/m, opcode 28 (vpmovm2b)
                # and 39 (vpmovd2m), legacy/REX
                # prefix before EVEX, VEX form.
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x09, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x29, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x76, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x29, 0xCA],
                            [0x62, 0x72, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x29, 0x09],
                            [0x62, 0xF2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
                            [0xC5, 0xF9, 0x29, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {2: SRC}, k={1: OLDK})
                    self.assertEqual(m.k[1], RESULT[name])
                    self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="k7-xmm15"):
                alt = sum((0xFF if i % 2 == 0 else 0) << (8 * i)
                          for i in range(16))
                m = run(mod, [0x62, 0xD2, 0x7E, 0x08, 0x29, 0xFF],
                        {15: alt}, k={7: OLDK})
                self.assertEqual(m.k[7], 0x5555)
            with self.subTest(mod=mod.__name__, op="zero-src"):
                m = run(mod, CASES["vpmovb2m"], {2: 0}, k={1: OLDK})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="ones-src"):
                m = run(mod, CASES["vpmovw2m"],
                        {2: (1 << 128) - 1}, k={1: OLDK})
                self.assertEqual(m.k[1], 0xFF)


if __name__ == "__main__":
    unittest.main()
