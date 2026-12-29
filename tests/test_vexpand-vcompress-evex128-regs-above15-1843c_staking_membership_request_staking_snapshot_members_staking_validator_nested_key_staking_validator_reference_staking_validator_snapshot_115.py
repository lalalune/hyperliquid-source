import sys, unittest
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

class FloatExpandCompress128RegsAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xA2, 0x7D, 0x0A, 0x88, 0xCA], ("vexpandps", ("x", 17), ("x", 18), 16, 2, 6)),
                    ([0x62, 0x02, 0x7D, 0x08, 0x88, 0xCA], ("vexpandps", ("x", 25), ("x", 26), 16, 0, 6)),
                    ([0x62, 0xE2, 0xFD, 0x8B, 0x88, 0xCA], ("vexpandpd", ("x", 17), ("x", 2), 16, 27, 6)),
                    ([0x62, 0xB2, 0x7D, 0x08, 0x88, 0xCA], ("vexpandps", ("x", 1), ("x", 18), 16, 0, 6)),
                    ([0x62, 0xA2, 0x7D, 0x0A, 0x8A, 0xD1], ("vcompressps", ("x", 17), ("x", 18), 16, 130, 6)),
                    ([0x62, 0x02, 0xFD, 0x8B, 0x8A, 0xD1], ("vcompresspd", ("x", 25), ("x", 26), 16, 155, 6)),
                    ([0x62, 0xE2, 0x7D, 0x08, 0x8A, 0xD1], ("vcompressps", ("x", 1), ("x", 18), 16, 128, 6)),
                    ([0x62, 0xB2, 0x7D, 0x08, 0x8A, 0xD1], ("vcompressps", ("x", 17), ("x", 2), 16, 128, 6)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xA2, 0x7D, 0x0A, 0x88, 0xCA]
                bad = []
                # both regs 0-15, m-mmmm, pp, vvvv, U, L'L, b, V',
                # z without mask, other opcode, memory operand
                for idx, val in [(1, 0xF2), (1, 0xA3), (2, 0x7C), (2, 0x75),
                                 (2, 0x79), (3, 0x2A), (3, 0x4A), (3, 0x1A),
                                 (3, 0x02), (3, 0x80), (4, 0x8D), (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [10, 11, 12, 13]; old = [0xA000, 0xA001, 0xA002, 0xA003]
                # vexpandps xmm17{k2}, xmm18 merging, k2=0101, upper zeroed
                m = machine(mod, xmm={17: pack(old, 32), 18: pack(src, 32)}, k={2: 5})
                m.zmm[17] = (1 << 512) - 1
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x0A, 0x88, 0xCA]))
                self.assertEqual(m.xmm[17], pack([10, 0xA001, 11, 0xA003], 32))
                self.assertEqual(m.zmm[17], m.xmm[17])
                # vexpandpd xmm17{k3}{z}, xmm2, k3=10
                m = machine(mod, xmm={17: pack([0xA0, 0xA1], 64), 2: pack([100, 101], 64)}, k={3: 2})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x8B, 0x88, 0xCA]))
                self.assertEqual(m.xmm[17], pack([0, 100], 64))
                # unmasked vexpandps xmm25, xmm26
                m = machine(mod, xmm={25: pack(old, 32), 26: pack(src, 32)})
                m.zmm[25] = (1 << 512) - 1
                m.step(dec(mod, [0x62, 0x02, 0x7D, 0x08, 0x88, 0xCA]))
                self.assertEqual(m.xmm[25], pack(src, 32))
                self.assertEqual(m.zmm[25], pack(src, 32))
                # source above 15 only: vexpandps xmm1, xmm18
                m = machine(mod, xmm={1: pack(old, 32), 18: pack(src, 32)})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x08, 0x88, 0xCA]))
                self.assertEqual(m.xmm[1], pack(src, 32))
                # vcompressps xmm17{k2}, xmm18 merging
                m = machine(mod, xmm={17: pack(old, 32), 18: pack(src, 32)}, k={2: 5})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x0A, 0x8A, 0xD1]))
                self.assertEqual(m.xmm[17], pack([10, 12, 0xA002, 0xA003], 32))
                # vcompresspd xmm25{k3}{z}, xmm26, k3=10
                m = machine(mod, xmm={25: pack([0xA0, 0xA1], 64), 26: pack([100, 101], 64)}, k={3: 2})
                m.step(dec(mod, [0x62, 0x02, 0xFD, 0x8B, 0x8A, 0xD1]))
                self.assertEqual(m.xmm[25], pack([101, 0], 64))
                # vcompressps xmm1, xmm18 unmasked (source above 15)
                m = machine(mod, xmm={1: pack(old, 32), 18: pack(src, 32)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x08, 0x8A, 0xD1]))
                self.assertEqual(m.xmm[1], pack(src, 32))
                # vcompressps xmm17, xmm2 unmasked (destination above 15)
                m = machine(mod, xmm={17: pack(old, 32), 2: pack(src, 32)})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x08, 0x8A, 0xD1]))
                self.assertEqual(m.xmm[17], pack(src, 32))

if __name__ == "__main__":
    unittest.main()
