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

def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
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

class RegsAbove15Vcvt2udq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xA1, 0x7C, 0x48, 0x79, 0xCA], "vcvtps2udq", 17, 18, 64, 2),
                    ([0x62, 0x01, 0x7C, 0x28, 0x78, 0xCA], "vcvttps2udq", 25, 26, 32, 65),
                    ([0x62, 0xA1, 0xFC, 0x48, 0x79, 0xCA], "vcvtpd2udq", 17, 18, 64, 18),
                    ([0x62, 0xA1, 0xFC, 0x28, 0x78, 0xCA], "vcvttpd2udq", 17, 18, 32, 81),
                    ([0x62, 0xB1, 0x7C, 0x48, 0x79, 0xCA], "vcvtps2udq", 1, 18, 64, 2),
                    ([0x62, 0xE1, 0x7C, 0x48, 0x79, 0xCA], "vcvtps2udq", 17, 2, 64, 2),
                    ([0x62, 0x01, 0xFC, 0x48, 0x79, 0xCA], "vcvtpd2udq", 25, 26, 64, 18),
                ]
                for raw, op, a, b, width, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), ("x", b), width, cc, 6))
                base = [0x62, 0xA1, 0x7C, 0x48, 0x79, 0xCA]
                bad = []
                # both regs 0-15, m-mmmm, pp, vvvv, U, b=1, V'=0,
                # aaa!=0, z=1, L'L=00, L'L=11, other opcode, memory
                for idx, val in [(1, 0xF1), (1, 0xA2), (2, 0x7D), (2, 0x74),
                                 (2, 0x78), (3, 0x58), (3, 0x40), (3, 0x49),
                                 (3, 0xC8), (3, 0x08), (3, 0x68), (4, 0x7A),
                                 (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2udq zmm17, zmm18 rounding, all 16 lanes
                m = machine(mod, zmm={17: (1 << 512) - 1, 18: packf(PS)})
                m.step(dec(mod, [0x62, 0xA1, 0x7C, 0x48, 0x79, 0xCA]))
                want = [0, 2, 2, 0, 1, F, 4, 0xFFFFFF00, F, 0, 10, 11, 0, F, 123, 8]
                self.assertEqual(m.zmm[17], pack32(want))
                self.assertEqual(m.xmm[17], pack32(want) & ((1 << 128) - 1))
                # vcvttps2udq ymm25, ymm26 truncating, upper zeroed
                m = machine(mod, zmm={25: (1 << 512) - 1, 26: packf(PS)})
                m.step(dec(mod, [0x62, 0x01, 0x7C, 0x28, 0x78, 0xCA]))
                self.assertEqual(m.zmm[25], pack32([0, 1, 2, 0, 0, 0, 3, 0xFFFFFF00]))
                # vcvtpd2udq ymm17, zmm18 rounding, bits above 255 zeroed
                m = machine(mod, zmm={17: (1 << 512) - 1, 18: packd(PD)})
                m.step(dec(mod, [0x62, 0xA1, 0xFC, 0x48, 0x79, 0xCA]))
                self.assertEqual(m.zmm[17], pack32([0, 2, 2, 0, 1, F, F, F]))
                self.assertEqual(m.xmm[17], pack32([0, 2, 2, 0]) )
                # vcvttpd2udq xmm17, ymm18 truncating, bits above 127 zeroed
                m = machine(mod, zmm={17: (1 << 512) - 1, 18: packd(PD)})
                m.step(dec(mod, [0x62, 0xA1, 0xFC, 0x28, 0x78, 0xCA]))
                self.assertEqual(m.zmm[17], pack32([0, 1, 2, 0]))
                # source above 15 only: vcvtps2udq zmm1, zmm18
                m = machine(mod, zmm={1: (1 << 512) - 1, 18: packf(PS)})
                m.step(dec(mod, [0x62, 0xB1, 0x7C, 0x48, 0x79, 0xCA]))
                self.assertEqual(m.zmm[1], pack32(want))
                self.assertEqual(m.xmm[1], pack32(want) & ((1 << 128) - 1))

if __name__ == "__main__":
    unittest.main()
