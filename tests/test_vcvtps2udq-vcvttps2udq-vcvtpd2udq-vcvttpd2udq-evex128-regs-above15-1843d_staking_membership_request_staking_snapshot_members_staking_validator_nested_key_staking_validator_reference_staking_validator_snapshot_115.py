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

def machine(mod, xmm=None, k=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v; m.zmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

def packf(vals):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i) for i, v in enumerate(vals))

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

class Vcvt128RegsAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xA1, 0x7C, 0x0A, 0x79, 0xCA], ("vcvtps2udq", ("x", 17), ("x", 18), 16, 2, 6)),
                    ([0x62, 0x01, 0x7C, 0x08, 0x78, 0xCA], ("vcvttps2udq", ("x", 25), ("x", 26), 16, 64, 6)),
                    ([0x62, 0xE1, 0xFC, 0x8B, 0x79, 0xCA], ("vcvtpd2udq", ("x", 17), ("x", 2), 16, 27, 6)),
                    ([0x62, 0xB1, 0xFC, 0x08, 0x78, 0xCA], ("vcvttpd2udq", ("x", 1), ("x", 18), 16, 80, 6)),
                    ([0x62, 0xB1, 0x7C, 0x08, 0x79, 0xCA], ("vcvtps2udq", ("x", 1), ("x", 18), 16, 0, 6)),
                    ([0x62, 0x01, 0xFC, 0x8F, 0x78, 0xCA], ("vcvttpd2udq", ("x", 25), ("x", 26), 16, 95, 6)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xA1, 0x7C, 0x0A, 0x79, 0xCA]
                bad = []
                # both regs 0-15, m-mmmm, pp, vvvv, U, L'L, b, V',
                # z without mask, other opcode, memory operand
                for idx, val in [(1, 0xF1), (1, 0xA2), (2, 0x7D), (2, 0x74),
                                 (2, 0x78), (3, 0x2A), (3, 0x4A), (3, 0x1A),
                                 (3, 0x02), (3, 0x80), (4, 0x7A), (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                old = [0xA000, 0xA001, 0xA002, 0xA003]
                # vcvtps2udq xmm17{k2}, xmm18 merging, k2=0101
                m = machine(mod, xmm={17: pack(old, 32), 18: packf([0.5, 1.5, -1.5, 2.5])}, k={2: 5})
                m.zmm[17] = (1 << 512) - 1
                m.step(dec(mod, [0x62, 0xA1, 0x7C, 0x0A, 0x79, 0xCA]))
                self.assertEqual(m.xmm[17], pack([0, 0xA001, 0xFFFFFFFF, 0xA003], 32))
                self.assertEqual(m.zmm[17], m.xmm[17])
                # vcvttps2udq xmm25, xmm26 unmasked
                m = machine(mod, xmm={25: pack(old, 32), 26: packf([2.5, -0.9, float("nan"), float("inf")])})
                m.zmm[25] = (1 << 512) - 1
                m.step(dec(mod, [0x62, 0x01, 0x7C, 0x08, 0x78, 0xCA]))
                self.assertEqual(m.xmm[25], pack([2, 0, 0xFFFFFFFF, 0xFFFFFFFF], 32))
                self.assertEqual(m.zmm[25], m.xmm[25])
                # vcvtpd2udq xmm17{k3}{z}, xmm2, k3=10, bits above 63 zeroed
                m = machine(mod, xmm={17: pack(old, 32), 2: packd([0.5, 4294967295.5])}, k={3: 2})
                m.zmm[17] = (1 << 512) - 1
                m.step(dec(mod, [0x62, 0xE1, 0xFC, 0x8B, 0x79, 0xCA]))
                self.assertEqual(m.xmm[17], pack([0, 0xFFFFFFFF], 32))
                self.assertEqual(m.zmm[17], m.xmm[17])
                # vcvttpd2udq xmm1, xmm18 unmasked (source above 15)
                m = machine(mod, xmm={1: pack(old, 32), 18: packd([-0.9, 2.5])})
                m.step(dec(mod, [0x62, 0xB1, 0xFC, 0x08, 0x78, 0xCA]))
                self.assertEqual(m.xmm[1], pack([0, 2], 32))
                # vcvtps2udq xmm1, xmm18 unmasked, ties to even
                m = machine(mod, xmm={1: pack(old, 32), 18: packf([0.5, 1.5, 2.5, -0.4])})
                m.step(dec(mod, [0x62, 0xB1, 0x7C, 0x08, 0x79, 0xCA]))
                self.assertEqual(m.xmm[1], pack([0, 2, 2, 0], 32))
                # vcvttpd2udq xmm25{k7}, xmm26 merging, k7=01
                m = machine(mod, xmm={25: pack(old, 32), 26: packd([3.9, 4.9])}, k={7: 1})
                m.step(dec(mod, [0x62, 0x01, 0xFC, 0x0F, 0x78, 0xCA]))
                self.assertEqual(m.xmm[25], pack([3, 0xA001], 32))

if __name__ == "__main__":
    unittest.main()
