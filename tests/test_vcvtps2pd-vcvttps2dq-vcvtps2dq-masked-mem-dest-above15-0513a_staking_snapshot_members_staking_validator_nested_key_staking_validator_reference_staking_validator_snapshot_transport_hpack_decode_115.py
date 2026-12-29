import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def packf(vals): return sum(fbits(v) << (32 * i) for i, v in enumerate(vals))
def packd(vals): return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))
def packi(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

MEM = [1.5, -2.5, 3.5, 0.25, 100.75, -0.5, 7.0, -9.25] + [i * 1.5 - 3.0 for i in range(8)]
OLD = [100.0 + i for i in range(16)]

class MaskedMemDestAbove15Vcvtps2pdVcvttps2dqVcvtps2dq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0x48, 0x04], "vcvtps2pd", 17, ("m", 0, None, 1, 32, False), 16, 2, 7),
                    ([0x62, 0x21, 0x7E, 0xAB, 0x5B, 0x4C, 0x81, 0x02], "vcvttps2dq", 25, ("m", 1, 8, 4, 64, False), 32, 91, 8),
                    ([0x62, 0x61, 0x7D, 0xCF, 0x5B, 0x38], "vcvtps2dq", 31, ("m", 0, None, 1, 0, False), 64, 175, 6),
                    ([0x62, 0xE1, 0x7E, 0x09, 0x5B, 0x00], "vcvttps2dq", 16, ("m", 0, None, 1, 0, False), 16, 65, 6),
                    ([0x62, 0xE1, 0x7D, 0x2A, 0x5B, 0x48, 0x01], "vcvtps2dq", 17, ("m", 0, None, 1, 32, False), 32, 146, 7),
                    ([0x62, 0xE1, 0x7C, 0x4A, 0x5A, 0x48, 0x02], "vcvtps2pd", 17, ("m", 0, None, 1, 64, False), 64, 34, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0xFC), (2, 0x7D), (2, 0x7E), (2, 0x7F), (2, 0x74), (2, 0x78),
                                 (3, 0x1A), (3, 0x02), (3, 0x6A), (3, 0x08),
                                 (4, 0x51), (4, 0x5E), (4, 0x58),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2pd xmm17{k2=1}, [rax+32] merging per qword, upper zeroed
                m = machine(mod, zmm={17: packd(OLD[:2]) | (0xFF << 200)}, k={2: 1}, mem={32: (8, packf(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], packd([MEM[0], OLD[1]]))
                self.assertEqual(m.xmm[17], packd([MEM[0], OLD[1]]))
                # vcvttps2dq ymm25{k3=0x5A}{z}, [rcx+r8*4+64] zeroing via SIB
                m = machine(mod, zmm={25: packf(OLD[:8])}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={64: (32, packf(MEM[:8]))})
                m.step(dec(mod, [0x62, 0x21, 0x7E, 0xAB, 0x5B, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], packi([int(MEM[i]) if (0x5A >> i) & 1 else 0 for i in range(8)]))
                # vcvtps2dq zmm31{k7=0x8001}{z}, [rax] zeroing, round nearest even
                m = machine(mod, zmm={31: packf(OLD)}, k={7: 0x8001}, mem={0: (64, packf(MEM))})
                m.step(dec(mod, [0x62, 0x61, 0x7D, 0xCF, 0x5B, 0x38]))
                self.assertEqual(m.zmm[31], packi([round(MEM[0])] + [0] * 14 + [round(MEM[15])]))
                # vcvtps2pd zmm17{k2=0xA5}, [rax+64] merging per qword
                m = machine(mod, zmm={17: packd(OLD[:8])}, k={2: 0xA5}, mem={64: (32, packf(MEM[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x4A, 0x5A, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], packd([MEM[i] if (0xA5 >> i) & 1 else OLD[i] for i in range(8)]))
                # vcvtps2dq ymm17{k2=0xFF}, [rax+32] merging (dest 17, modrm reg 1)
                m = machine(mod, zmm={17: packf(OLD[:8])}, k={2: 0xFF}, mem={32: (32, packf(MEM[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x2A, 0x5B, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packi([round(v) for v in MEM[:8]]))
                # vcvttps2dq xmm16{k1=0xF}, [rax] merging
                m = machine(mod, zmm={16: packf(OLD[:4])}, k={1: 0xF}, mem={0: (16, packf(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7E, 0x09, 0x5B, 0x00]))
                self.assertEqual(m.zmm[16], packi([int(v) for v in MEM[:4]]))
                # indefinite results: NaN/inf/overflow to 0x80000000, ties to even
                raw = sum(v << (32 * i) for i, v in enumerate([0x7FC00001, 0x7F800000, 0x4F000000, 0x40200000]))
                m = machine(mod, zmm={16: packf(OLD[:4])}, k={1: 0xF}, mem={0: (16, raw)})
                m.step(dec(mod, [0x62, 0xE1, 0x7E, 0x09, 0x5B, 0x00]))
                self.assertEqual(m.zmm[16], packi([-0x80000000, -0x80000000, -0x80000000, 2]))
                # vcvtps2pd NaN payload shifted and quieted, inf preserved
                m = machine(mod, zmm={17: packd(OLD[:2])}, k={2: 3}, mem={32: (8, 0x7F800001 | 0xFF800000 << 32)})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], 0x7FF8000020000000 | 0xFFF0000000000000 << 64)
if __name__ == "__main__":
    unittest.main()
