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
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8; m.zmm = [0] * 16
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packf(vals):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i) for i, v in enumerate(vals))

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

PS = [0.5, 1.5, 2.5, -0.4, 0.9, -0.9, 3.5, 4294967040.0,
      -1.5, 0.0, 10.2, 10.8, -0.5, 1e10, 123.0, 7.5]
PD = [0.5, 1.5, 2.5, -0.4, 0.9, -0.9, 4294967295.5, 4294967295.9]
F = 0xFFFFFFFF

class EvexbRoundingSaeVcvt2udq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0x7C, 0x18, 0x79, 0xCA], "vcvtps2udq", 0),
                    ([0x62, 0xF1, 0x7C, 0x38, 0x79, 0xCA], "vcvtps2udq", 1),
                    ([0x62, 0xF1, 0x7C, 0x58, 0x79, 0xCA], "vcvtps2udq", 2),
                    ([0x62, 0xF1, 0x7C, 0x78, 0x79, 0xCA], "vcvtps2udq", 3),
                    ([0x62, 0xF1, 0x7C, 0x18, 0x78, 0xCA], "vcvttps2udq", 64),
                    ([0x62, 0xF1, 0xFC, 0x18, 0x79, 0xCA], "vcvtpd2udq", 16),
                    ([0x62, 0xF1, 0xFC, 0x78, 0x79, 0xCA], "vcvtpd2udq", 19),
                    ([0x62, 0xF1, 0xFC, 0x18, 0x78, 0xCA], "vcvttpd2udq", 80),
                ]
                for raw, op, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", 1), ("x", 2), 64, cc, 6))
                # dest/source extension by 8: vcvtps2udq zmm9, zmm10 {rn-sae}
                r = dec(mod, [0x62, 0x51, 0x7C, 0x18, 0x79, 0xCA])
                self.assertEqual((r.a, r.b), (("x", 9), ("x", 10)))
                base = [0x62, 0xF1, 0x7C, 0x18, 0x79, 0xCA]
                bad = []
                # R'=0, X=0 (source above 15), m-mmmm, pp, vvvv, U,
                # b=0, V'=0, aaa!=0, z=1, other opcode, memory operand
                for idx, val in [(1, 0xE1), (1, 0xB1), (1, 0xF2), (2, 0x7D),
                                 (2, 0x74), (2, 0x78), (3, 0x08), (3, 0x10),
                                 (3, 0x19), (3, 0x98), (4, 0x7A), (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                # truncating with rounding mode other than rn ({sae} only)
                for p2 in (0x38, 0x58, 0x78):
                    bad.append([0x62, 0xF1, 0x7C, p2, 0x78, 0xCA])
                    bad.append([0x62, 0xF1, 0xFC, p2, 0x78, 0xCA])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute_ps(self):
        exp = {
            0x18: [0, 2, 2, 0, 1, F, 4, 0xFFFFFF00, F, 0, 10, 11, 0, F, 123, 8],
            0x38: [0, 1, 2, F, 0, F, 3, 0xFFFFFF00, F, 0, 10, 10, F, F, 123, 7],
            0x58: [1, 2, 3, 0, 1, 0, 4, 0xFFFFFF00, F, 0, 11, 11, 0, F, 123, 8],
            0x78: [0, 1, 2, 0, 0, 0, 3, 0xFFFFFF00, F, 0, 10, 10, 0, F, 123, 7],
        }
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for p2, want in exp.items():
                    m = machine(mod, zmm={1: (1 << 512) - 1, 2: packf(PS)})
                    m.step(dec(mod, [0x62, 0xF1, 0x7C, p2, 0x79, 0xCA]))
                    self.assertEqual(m.zmm[1], pack32(want))
                    self.assertEqual(m.xmm[1], pack32(want) & ((1 << 128) - 1))
                # truncating {sae} equals rz
                m = machine(mod, zmm={1: (1 << 512) - 1, 2: packf(PS)})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0x18, 0x78, 0xCA]))
                self.assertEqual(m.zmm[1], pack32(exp[0x78]))

    def test_execute_pd(self):
        exp = {
            0x18: [0, 2, 2, 0, 1, F, F, F],
            0x38: [0, 1, 2, F, 0, F, F, F],
            0x58: [1, 2, 3, 0, 1, 0, F, F],
            0x78: [0, 1, 2, 0, 0, 0, F, F],
        }
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for p2, want in exp.items():
                    m = machine(mod, zmm={1: (1 << 512) - 1, 2: packd(PD)})
                    m.step(dec(mod, [0x62, 0xF1, 0xFC, p2, 0x79, 0xCA]))
                    # ymm destination: bits above 255 zeroed
                    self.assertEqual(m.zmm[1], pack32(want))
                    self.assertEqual(m.xmm[1], pack32(want) & ((1 << 128) - 1))
                m = machine(mod, zmm={1: (1 << 512) - 1, 2: packd(PD)})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x18, 0x78, 0xCA]))
                self.assertEqual(m.zmm[1], pack32(exp[0x78]))

if __name__ == "__main__":
    unittest.main()
