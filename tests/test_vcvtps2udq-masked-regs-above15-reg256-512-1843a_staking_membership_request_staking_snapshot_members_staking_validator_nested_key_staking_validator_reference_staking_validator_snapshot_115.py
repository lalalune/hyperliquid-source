import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packf(vals):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i) for i, v in enumerate(vals))

PS = [0.5, 1.5, 2.5, -0.4, 0.9, -0.9, 3.5, 4294967040.0,
      -1.5, 0.0, 10.2, 10.8, -0.5, 1e10, 123.0, 7.5]
F = 0xFFFFFFFF
WANT = [0, 2, 2, 0, 1, F, 4, 0xFFFFFF00, F, 0, 10, 11, 0, F, 123, 8]

class RegsAbove15MaskedVcvtps2udq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xA1, 0x7C, 0x4A, 0x79, 0xCA], "vcvtps2udq", 17, 18, 64, 34),
                    ([0x62, 0x01, 0x7C, 0xAB, 0x78, 0xCA], "vcvttps2udq", 25, 26, 32, 91),
                    ([0x62, 0xB1, 0x7C, 0x4A, 0x79, 0xCA], "vcvtps2udq", 1, 18, 64, 34),
                    ([0x62, 0xE1, 0x7C, 0x4A, 0x79, 0xCA], "vcvtps2udq", 17, 2, 64, 34),
                    ([0x62, 0xA1, 0x7C, 0xAF, 0x78, 0xCA], "vcvttps2udq", 17, 18, 32, 95),
                ]
                for raw, op, a, b, width, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), ("x", b), width, cc, 6))
                base = [0x62, 0xA1, 0x7C, 0x4A, 0x79, 0xCA]
                bad = []
                # both regs 0-15, m-mmmm, pp, W=1 pd, vvvv, U,
                # aaa=0 unmasked, b=1, V'=0, L'L=00, L'L=11,
                # other opcode, memory operand
                for idx, val in [(1, 0xF1), (1, 0xA2), (2, 0x7D), (2, 0xFC),
                                 (2, 0x74), (2, 0x78), (3, 0x48), (3, 0x5A),
                                 (3, 0x42), (3, 0x0A), (3, 0x6A), (4, 0x7A),
                                 (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2udq zmm17{k2=0x35A5}, zmm18 merging
                old = [100 + i for i in range(16)]
                m = machine(mod, zmm={17: pack32(old), 18: packf(PS)}, k={2: 0x35A5})
                m.step(dec(mod, [0x62, 0xA1, 0x7C, 0x4A, 0x79, 0xCA]))
                want = [WANT[i] if 0x35A5 >> i & 1 else old[i] for i in range(16)]
                self.assertEqual(m.zmm[17], pack32(want))
                self.assertEqual(m.xmm[17], pack32(want) & ((1 << 128) - 1))
                # vcvttps2udq ymm25{k3=5}{z}, ymm26 truncating zeroing
                m = machine(mod, zmm={25: (1 << 512) - 1, 26: packf(PS)}, k={3: 5})
                m.step(dec(mod, [0x62, 0x01, 0x7C, 0xAB, 0x78, 0xCA]))
                self.assertEqual(m.zmm[25], pack32([0, 0, 2, 0, 0, 0, 0, 0]))
                # source above 15 only: vcvtps2udq zmm1{k2=all}, zmm18
                m = machine(mod, zmm={1: (1 << 512) - 1, 18: packf(PS)}, k={2: 0xFFFF})
                m.step(dec(mod, [0x62, 0xB1, 0x7C, 0x4A, 0x79, 0xCA]))
                self.assertEqual(m.zmm[1], pack32(WANT))
                # dest above 15 only: vcvtps2udq zmm17{k2}, zmm2 merging
                m = machine(mod, zmm={17: pack32(old), 2: packf(PS)}, k={2: 0x00FF})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x4A, 0x79, 0xCA]))
                self.assertEqual(m.zmm[17], pack32(WANT[:8] + old[8:]))
                # aliasing snapshot: vcvtps2udq zmm17{k2=1}, zmm17
                m = machine(mod, zmm={17: packf(PS)}, k={2: 1})
                raw = [0x62, 0xA1, 0x7C, 0x4A, 0x79, 0xC9]
                m.step(dec(mod, raw))
                got = [m.zmm[17] >> (32 * i) & 0xFFFFFFFF for i in range(16)]
                self.assertEqual(got[0], 0)
                self.assertEqual(got[1], struct.unpack("<I", struct.pack("<f", 1.5))[0])

if __name__ == "__main__":
    unittest.main()
