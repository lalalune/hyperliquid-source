import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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
def packbits(vals, elem=4): return sum(v << (elem * 8 * i) for i, v in enumerate(vals))

MEM32 = [0x00000000, 0x80000000, 0x7F800000, 0xFF800000, 0x7FC00001, 0xFFC12345,
         0x7F800001, 0x00000001, 0x007FFFFF, 0x00800000, 0x3F800000, 0xBFC00000,
         0x7F7FFFFF, 0x00400000, 0x40000000, 0x3F000000]
# native-verified (AVX512F/VL hardware) exact results for MEM32
EXP32 = [0xFF800000, 0xFF800000, 0x7F800000, 0x7F800000, 0x7FC00001, 0xFFC12345,
         0x7FC00001, 0xC3150000, 0xC2FE0000, 0xC2FC0000, 0x00000000, 0x00000000,
         0x42FE0000, 0xC2FE0000, 0x3F800000, 0xBF800000]
MANT32 = {
 0: [0x3F800000, 0xBF800000, 0x3F800000, 0xBF800000, 0x7FC00001, 0xFFC12345,
     0x7FC00001, 0x3F800000, 0x3FFFFFFE, 0x3F800000, 0x3F800000, 0xBFC00000,
     0x3FFFFFFF, 0x3F800000, 0x3F800000, 0x3F800000],
 1: [0x3F800000, 0xBF800000, 0x3F800000, 0xBF800000, 0x7FC00001, 0xFFC12345,
     0x7FC00001, 0x3F000000, 0x3F7FFFFE, 0x3F000000, 0x3F000000, 0xBF400000,
     0x3F7FFFFF, 0x3F000000, 0x3F000000, 0x3F000000],
 2: [0x3F800000, 0x3F800000, 0x3F800000, 0x3F800000, 0x7FC00001, 0xFFC12345,
     0x7FC00001, 0x3F800000, 0x3FFFFFFE, 0x3F800000, 0x3F800000, 0x3FC00000,
     0x3FFFFFFF, 0x3F800000, 0x3F800000, 0x3F800000],
 3: [0x3F800000, 0x3F800000, 0x3F800000, 0x3F800000, 0x7FC00001, 0xFFC12345,
     0x7FC00001, 0x3F000000, 0x3F7FFFFE, 0x3F000000, 0x3F000000, 0x3F400000,
     0x3F7FFFFF, 0x3F000000, 0x3F000000, 0x3F000000],
}
MEM64 = [0, 0x8000000000000000, 0x7FF0000000000000, 0xFFF0000000000000,
         0x7FF8000000000001, 0x0000000000000001, 0x3FF0000000000000, 0x000FFFFFFFFFFFFF]
EXP64 = [0xFFF0000000000000, 0xFFF0000000000000, 0x7FF0000000000000, 0x7FF0000000000000,
         0x7FF8000000000001, 0xC090C80000000000, 0x0000000000000000, 0xC08FF80000000000]
OLD = [100.0 + i for i in range(16)]

def model(kind, mask, lanes, zero, imm=0):
    out = []
    for i in range(lanes):
        if (mask >> i) & 1:
            out.append(EXP32[i] if kind == 0 else EXP64[i] if kind == 1 else MANT32[imm & 3][i])
        elif zero:
            out.append(0)
        else:
            out.append(fbits(OLD[i]) if kind != 1 else struct.unpack("<Q", struct.pack("<d", OLD[i]))[0])
    return packbits(out, 8 if kind == 1 else 4)

class MaskedMemDestAbove15VgetexppsVgetexppdVgetmantps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x42, 0x48, 0x04], "vgetexpps", 17, ("m", 0, None, 1, 64, False), 16, 2, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x42, 0x4C, 0x81, 0x02], "vgetexpps", 25, ("m", 1, 8, 4, 64, False), 32, 27, 8),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x42, 0x38], "vgetexppd", 31, ("m", 0, None, 1, 0, False), 64, 111, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x42, 0x00], "vgetexpps", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0xFD, 0x2A, 0x42, 0x48, 0x01], "vgetexppd", 17, ("m", 0, None, 1, 32, False), 32, 82, 7),
                    ([0x62, 0xE3, 0x7D, 0x4A, 0x26, 0x48, 0x01, 0x01], "vgetmantps", 17, ("m", 0, None, 1, 64, False), 64, 418, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x42, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE4),
                                 (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x79), (2, 0x75), (2, 0x3D),
                                 (3, 0x1A), (3, 0x08), (3, 0x6A), (3, 0x02),
                                 (4, 0x43), (4, 0x41), (4, 0x26),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE3, 0xFD, 0x0A, 0x26, 0x48, 0x04, 0x00])
                bad.append([0x62, 0xE3, 0x7D, 0x0A, 0x42, 0x48, 0x04])
                bad.append([0x62, 0xE2, 0x7D, 0x0A, 0x26, 0x48, 0x04, 0x00])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vgetexpps xmm17{k2=5}, [rax+64] merging, upper zeroed, specials
                m = machine(mod, zmm={17: packf(OLD[:4]) | (0xFF << 200)}, k={2: 5}, mem={64: (16, packbits(MEM32[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x42, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 5, 4, False))
                self.assertEqual(m.xmm[17], model(0, 5, 4, False))
                # vgetexpps ymm25{k3=0x5A}{z}, [rcx+r8*4+64] zeroing via SIB
                m = machine(mod, zmm={25: packf(OLD[:8])}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={64: (32, packbits(MEM32[:8]))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x42, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(0, 0x5A, 8, True))
                # vgetexppd zmm31{k7=0x81}{z}, [rax] zeroing, per-qword mask, specials
                m = machine(mod, zmm={31: packf(OLD)}, k={7: 0x81}, mem={0: (64, packbits(MEM64, 8))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x42, 0x38]))
                self.assertEqual(m.zmm[31], model(1, 0x81, 8, True))
                # vgetexppd ymm17{k2=0x5}, [rax+32] merging
                m = machine(mod, zmm={17: packbits([struct.unpack("<Q", struct.pack("<d", v))[0] for v in OLD[:4]], 8)},
                            k={2: 0x5}, mem={32: (32, packbits(MEM64[:4], 8))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x42, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0x5, 4, False))
                # vgetmantps zmm17{k2=0xA5A5}, [rax+64], imm8=1 merging
                m = machine(mod, zmm={17: packf(OLD)}, k={2: 0xA5A5}, mem={64: (64, packbits(MEM32))})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x4A, 0x26, 0x48, 0x01, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA5A5, 16, False, 1))
                # vgetexpps xmm16{k1=0xF}, [rax] merging, dest 16
                m = machine(mod, zmm={16: packf(OLD[:4])}, k={1: 0xF}, mem={0: (16, packbits(MEM32[12:16]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x09, 0x42, 0x00]))
                self.assertEqual(m.zmm[16], packbits(EXP32[12:16]))
                # vgetmantps all imm8[1:0] over full specials, xmm17{k2=0xF} [rax+64]
                for imm in range(4):
                    m = machine(mod, zmm={17: packf(OLD[:4])}, k={2: 0xF}, mem={64: (16, packbits(MEM32[8:12]))})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x0A, 0x26, 0x48, 0x04, imm]))
                    self.assertEqual(m.zmm[17], packbits(MANT32[imm][8:12]))
                # vgetexpps zmm full specials zeroing k2=0x8005 via ymm/zmm form bytes
                m = machine(mod, zmm={17: packf(OLD)}, k={2: 0x8005}, mem={64: (64, packbits(MEM32))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0xCA, 0x42, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x8005, 16, True))
if __name__ == "__main__":
    unittest.main()
