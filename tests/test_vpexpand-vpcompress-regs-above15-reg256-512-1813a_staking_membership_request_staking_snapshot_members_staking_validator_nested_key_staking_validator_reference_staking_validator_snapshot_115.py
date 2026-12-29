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

def pack(vals, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i) for i, v in enumerate(vals))

class RegsAbove15IntExpandCompress(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xA2, 0x7D, 0x4A, 0x89, 0xCA], "vpexpandd", 17, 18, 64, 34),
                    ([0x62, 0x02, 0xFD, 0xAB, 0x89, 0xCA], "vpexpandq", 25, 26, 32, 91),
                    ([0x62, 0xA2, 0x7D, 0x4A, 0x8B, 0xD1], "vpcompressd", 17, 18, 64, 162),
                    ([0x62, 0x02, 0xFD, 0x28, 0x8B, 0xD1], "vpcompressq", 25, 26, 32, 208),
                    ([0x62, 0xB2, 0x7D, 0x4A, 0x89, 0xCA], "vpexpandd", 1, 18, 64, 34),
                    ([0x62, 0xB2, 0x7D, 0xCA, 0x8B, 0xCA], "vpcompressd", 18, 1, 64, 170),
                    ([0x62, 0xE2, 0x7D, 0x28, 0x89, 0xCA], "vpexpandd", 17, 2, 32, 16),
                    ([0x62, 0xE2, 0xFD, 0x4F, 0x8B, 0xCA], "vpcompressq", 2, 17, 64, 231),
                ]
                for raw, op, a, b, width, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), ("x", b), width, cc, 6))
                base = [0x62, 0xA2, 0x7D, 0x4A, 0x89, 0xCA]
                bad = []
                # both regs 0-15, m-mmmm, pp, vvvv, U, b=1, V'=0,
                # z with aaa=0, L'L=00, L'L=11, other opcode, memory
                for idx, val in [(1, 0xF2), (1, 0xA3), (2, 0x7C), (2, 0x75),
                                 (2, 0x6D), (3, 0x5A), (3, 0x42), (3, 0xC8),
                                 (3, 0x0A), (3, 0x6A), (4, 0x88), (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                srcd = list(range(100, 116)); oldd = list(range(1000, 1016))
                # vpexpandd zmm17{k2=0x35}, zmm18 merging
                m = machine(mod, zmm={17: pack(oldd, 32), 18: pack(srcd, 32)}, k={2: 0x35})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x4A, 0x89, 0xCA]))
                want = [100, 1001, 101, 1003, 102, 103, 1006, 1007,
                        1008, 1009, 1010, 1011, 1012, 1013, 1014, 1015]
                self.assertEqual(m.zmm[17], pack(want, 32))
                self.assertEqual(m.xmm[17], pack(want, 32) & ((1 << 128) - 1))
                # vpexpandq ymm25{k3=5}{z}, ymm26 zeroing, upper zeroed
                m = machine(mod, zmm={25: (1 << 512) - 1,
                    26: pack([11, 22, 33, 44, 55, 66, 77, 88], 64)}, k={3: 5})
                m.step(dec(mod, [0x62, 0x02, 0xFD, 0xAB, 0x89, 0xCA]))
                self.assertEqual(m.zmm[25], pack([11, 0, 22, 0], 64))
                # vpcompressd zmm17{k2=0x35}, zmm18 merging tail
                m = machine(mod, zmm={17: pack(oldd, 32), 18: pack(srcd, 32)}, k={2: 0x35})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x4A, 0x8B, 0xD1]))
                want = [100, 102, 104, 105] + oldd[4:]
                self.assertEqual(m.zmm[17], pack(want, 32))
                # vpcompressq ymm25, ymm26 unmasked, upper zeroed
                m = machine(mod, zmm={25: (1 << 512) - 1,
                    26: pack([11, 22, 33, 44, 55, 66, 77, 88], 64)})
                m.step(dec(mod, [0x62, 0x02, 0xFD, 0x28, 0x8B, 0xD1]))
                self.assertEqual(m.zmm[25], pack([11, 22, 33, 44], 64))
                # source above 15 only: vpexpandd zmm1{k2}, zmm18
                m = machine(mod, zmm={1: pack(oldd, 32), 18: pack(srcd, 32)}, k={2: 0x35})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x4A, 0x89, 0xCA]))
                self.assertEqual(m.zmm[1], pack([100, 1001, 101, 1003, 102, 103]
                    + oldd[6:], 32))
                # aliasing snapshot: vpexpandd zmm17{k2}, zmm17
                m = machine(mod, zmm={17: pack(srcd, 32)}, k={2: 0x35})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x4A, 0x89, 0xC9]))
                want = [100, 101, 101, 103, 102, 103] + srcd[6:]
                self.assertEqual(m.zmm[17], pack(want, 32))

if __name__ == "__main__":
    unittest.main()
