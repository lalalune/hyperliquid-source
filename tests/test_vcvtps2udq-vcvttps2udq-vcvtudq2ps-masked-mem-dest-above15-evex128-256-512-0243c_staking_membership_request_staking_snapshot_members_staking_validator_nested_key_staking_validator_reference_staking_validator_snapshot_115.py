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

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packf(vals): return packd([struct.unpack("<I", struct.pack("<f", v))[0] for v in vals])
def fbits(v): return struct.unpack("<I", struct.pack("<f", v))[0]

def cvt_model(f, trunc):
    if trunc:
        return int(f) if -1.0 < f < 4294967296.0 else 0xFFFFFFFF
    if f != f or f >= 4294967296.0 or f < -0.5:
        return 0xFFFFFFFF
    r = round(f)
    return r if r < 4294967296 else 0xFFFFFFFF

FLOATS = [1.5, 2.5, -1.0, float("nan"), 4294967296.0, -0.4, -0.6, 0.5,
          3.5, 16777216.0, 1e10, -0.0, float("inf"), float("-inf"), 123456.75, 4294967040.0]

class MaskedMemDestAbove15Vcvtps2udqVcvttps2udqVcvtudq2ps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7C, 0x4A, 0x79, 0x48, 0x01], "vcvtps2udq", 17, ("m", 0, None, 1, 64, False), 64, 34, 7),
                    ([0x62, 0x21, 0x7C, 0xAB, 0x78, 0x4C, 0x81, 0x01], "vcvttps2udq", 25, ("m", 1, 8, 4, 32, False), 32, 91, 8),
                    ([0x62, 0xE1, 0x7F, 0x0A, 0x7A, 0x48, 0x01], "vcvtudq2ps", 17, ("m", 0, None, 1, 16, False), 16, 130, 7),
                    ([0x62, 0x61, 0x7C, 0x8F, 0x79, 0x38], "vcvtps2udq", 31, ("m", 0, None, 1, 0, False), 16, 15, 6),
                    ([0x62, 0xE1, 0x7C, 0x4A, 0x78, 0x48, 0x01], "vcvttps2udq", 17, ("m", 0, None, 1, 64, False), 64, 98, 7),
                    ([0x62, 0xE1, 0x7F, 0x4A, 0x7A, 0x48, 0x01], "vcvtudq2ps", 17, ("m", 0, None, 1, 64, False), 64, 162, 7),
                    ([0x62, 0x21, 0x7F, 0xAB, 0x7A, 0x4C, 0x81, 0x01], "vcvtudq2ps", 25, ("m", 1, 8, 4, 32, False), 32, 155, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x4A, 0x79, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0),
                                 (2, 0x7D), (2, 0x7F), (2, 0xFC), (2, 0x74), (2, 0x78),
                                 (3, 0x48), (3, 0x5A), (3, 0x42), (3, 0x6A),
                                 (4, 0x7B), (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE1, 0x7F, 0x4A, 0x79, 0x48, 0x01])
                bad.append([0x62, 0xE1, 0x7C, 0x4A, 0x7A, 0x48, 0x01])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2udq zmm17{k2=0xA5A5}, [rax+64] merging, nearest-even, indefinite 0xFFFFFFFF
                dest = [1000 + i for i in range(16)]; k = 0xA5A5
                m = machine(mod, zmm={17: packd(dest)}, k={2: k}, mem={64: (64, packf(FLOATS))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x4A, 0x79, 0x48, 0x01]))
                want = [cvt_model(FLOATS[i], False) if (k >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vcvttps2udq ymm25{k3=0x5A}{z}, [rcx+r8*4+32] zeroing, truncation
                m = machine(mod, zmm={25: packd([1] * 8)}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={32: (32, packf(FLOATS[:8]))})
                m.step(dec(mod, [0x62, 0x21, 0x7C, 0xAB, 0x78, 0x4C, 0x81, 0x01]))
                want = [cvt_model(FLOATS[i], True) if (0x5A >> i) & 1 else 0 for i in range(8)]
                self.assertEqual(m.zmm[25], packd(want))
                # vcvtudq2ps xmm17{k2=5}, [rax+16] merging, upper zeroed
                u = [0, 16777217, 4294967295, 42]
                m = machine(mod, zmm={17: packf([1.25, 2.5, 3.75, 4.0]) | (0xFF << 200)}, k={2: 5}, mem={16: (16, packd(u))})
                m.step(dec(mod, [0x62, 0xE1, 0x7F, 0x0A, 0x7A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packd([fbits(float(u[0])), fbits(2.5), fbits(float(u[2])), fbits(4.0)]))
                # vcvtps2udq xmm31{k7=3}{z}, [rax] zeroing
                m = machine(mod, zmm={31: packd([1] * 4)}, k={7: 3}, mem={0: (16, packf([1.5, -1.0, 10.0, 20.0]))})
                m.step(dec(mod, [0x62, 0x61, 0x7C, 0x8F, 0x79, 0x38]))
                self.assertEqual(m.zmm[31], packd([2, 0xFFFFFFFF, 0, 0]))
                # vcvtudq2ps zmm17{k2=0x8001}, [rax+64] merging
                u = [i * 123456789 % (1 << 32) for i in range(16)]; dest = [2000 + i for i in range(16)]
                m = machine(mod, zmm={17: packd(dest)}, k={2: 0x8001}, mem={64: (64, packd(u))})
                m.step(dec(mod, [0x62, 0xE1, 0x7F, 0x4A, 0x7A, 0x48, 0x01]))
                want = [fbits(float(u[i])) if (0x8001 >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
if __name__ == "__main__":
    unittest.main()
