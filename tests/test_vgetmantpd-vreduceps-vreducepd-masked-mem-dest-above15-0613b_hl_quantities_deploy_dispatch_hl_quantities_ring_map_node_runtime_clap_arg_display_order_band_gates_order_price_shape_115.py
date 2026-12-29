import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_band_gates_115  # noqa: E402
import order_price_shape_115  # noqa: E402
MODULES = [hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, node_runtime_clap_arg_display_115, order_band_gates_115, order_price_shape_115]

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
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def packbits(vals, elem=4): return sum(v << (elem * 8 * i) for i, v in enumerate(vals))

MEM64 = [0, 0x8000000000000000, 0x7FF0000000000000, 0xFFF0000000000000,
         0x7FF8000000000001, 0x7FF4000000000000, 0x0000000000000001, 0x000FFFFFFFFFFFFF]
# native-verified (AVX512F/DQ/VL hardware) exact results
MANTPD = {
 0: [0x3FF0000000000000, 0xBFF0000000000000, 0x3FF0000000000000, 0xBFF0000000000000,
     0x7FF8000000000001, 0x7FFC000000000000, 0x3FF0000000000000, 0x3FFFFFFFFFFFFFFE],
 1: [0x3FF0000000000000, 0xBFF0000000000000, 0x3FF0000000000000, 0xBFF0000000000000,
     0x7FF8000000000001, 0x7FFC000000000000, 0x3FE0000000000000, 0x3FEFFFFFFFFFFFFE],
 2: [0x3FF0000000000000, 0x3FF0000000000000, 0x3FF0000000000000, 0x3FF0000000000000,
     0x7FF8000000000001, 0x7FFC000000000000, 0x3FF0000000000000, 0x3FFFFFFFFFFFFFFE],
 3: [0x3FF0000000000000, 0x3FF0000000000000, 0x3FF0000000000000, 0x3FF0000000000000,
     0x7FF8000000000001, 0x7FFC000000000000, 0x3FE0000000000000, 0x3FEFFFFFFFFFFFFE],
}
RED64 = [dbits(v) for v in (100.3, -100.3, 1.5, -1.5, 0.1, 3.7, 2.5, 0.5)]
REDPD = {
 0x00: [0x3FD3333333333300, 0xBFD3333333333300, 0xBFE0000000000000, 0x3FE0000000000000,
        0x3FB999999999999A, 0xBFD3333333333330, 0x3FE0000000000000, 0x3FE0000000000000],
 0x41: [0x3FA9999999999800, 0x3F8999999999A000, 0x8000000000000000, 0x8000000000000000,
        0x3FA3333333333334, 0x3F89999999999A00, 0x8000000000000000, 0x8000000000000000],
 0x82: [0xBF499999999A0000, 0xBF69999999998000, 0, 0,
        0xBF59999999999980, 0xBF69999999999800, 0, 0],
 0xF3: [0x3EE9999999800000, 0xBEE9999999800000, 0, 0,
        0x3EF999999999A000, 0x3EF3333333340000, 0, 0],
}
REDPSSP = {
 0x00: [0, 0, 0, 0, 0x7FF8000000000001, 0x7FFC000000000000, 1, 0x000FFFFFFFFFFFFF],
 0x82: [0, 0, 0, 0, 0x7FF8000000000001, 0x7FFC000000000000,
        0xBF6FFFFFFFFFFFFF, 0xBF6FFFFFFFFFFFFF],
}
RED32 = [fbits(v) for v in (100.3, -100.3, 1.5, -1.5, 0.1, 3.7, 2.5, 0.5)] + \
        [0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 1, 0x80000001, 0, 0x80000000]
REDPS = {
 0x00: [0x3E999A00, 0xBE999A00, 0xBF000000, 0x3F000000, 0x3DCCCCCD, 0xBE999998,
        0x3F000000, 0x3F000000, 0, 0, 0x7FC00001, 0x7FC00001, 1, 0x80000001, 0, 0],
 0x41: [0x3D4CD000, 0x3C4CC000, 0x80000000, 0x80000000, 0x3D19999A, 0x3C4CCD00,
        0x80000000, 0x80000000, 0, 0, 0x7FC00001, 0x7FC00001, 1, 0x3D7FFFFF,
        0x80000000, 0x80000000],
 0x82: [0xBA4C0000, 0xBB4D0000, 0, 0, 0xBACCCCC0, 0xBB4CCC00, 0, 0,
        0, 0, 0x7FC00001, 0x7FC00001, 0xBB7FFFFF, 0x80000001, 0, 0],
 0xF0: [0x37800000, 0xB7800000, 0, 0, 0xB6CCC000, 0xB74C0000, 0, 0,
        0, 0, 0x7FC00001, 0x7FC00001, 1, 0x80000001, 0, 0],
}
OLD = [100.0 + i for i in range(16)]

def model(table, mask, lanes, zero, elem):
    out = []
    for i in range(lanes):
        if (mask >> i) & 1:
            out.append(table[i])
        elif zero:
            out.append(0)
        else:
            out.append(fbits(OLD[i]) if elem == 4 else dbits(OLD[i]))
    return packbits(out, elem)

class MaskedMemDestAbove15VgetmantpdVreducepsVreducepd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xFD, 0x0A, 0x26, 0x48, 0x04, 0x01], "vgetmantpd", 17, ("m", 0, None, 1, 64, False), 16, 2 | 1 << 8, 8),
                    ([0x62, 0x23, 0xFD, 0xAB, 0x26, 0x4C, 0x81, 0x02, 0x02], "vgetmantpd", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 2 << 8, 9),
                    ([0x62, 0x63, 0xFD, 0xCF, 0x26, 0x38, 0x03], "vgetmantpd", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 3 << 8, 7),
                    ([0x62, 0xE3, 0xFD, 0x09, 0x26, 0x00, 0x00], "vgetmantpd", 16, ("m", 0, None, 1, 0, False), 16, 1, 7),
                    ([0x62, 0xE3, 0x7D, 0x0A, 0x56, 0x48, 0x04, 0x41], "vreduceps", 17, ("m", 0, None, 1, 64, False), 16, 2 | 64 | 0x41 << 8, 8),
                    ([0x62, 0xE3, 0xFD, 0x4A, 0x56, 0x48, 0x01, 0x82], "vreducepd", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 0x82 << 8, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x0A, 0x26, 0x48, 0x04, 0x01]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE4),
                                 (2, 0x7D), (2, 0xFC), (2, 0xFE), (2, 0xF9), (2, 0xF5), (2, 0xBD),
                                 (3, 0x1A), (3, 0x08), (3, 0x6A), (3, 0x02),
                                 (4, 0x27), (4, 0x57), (4, 0x42),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vgetmantpd xmm17{k2=2}, [rax+64], imm1 merging, upper zeroed
                m = machine(mod, zmm={17: packbits([dbits(v) for v in OLD[:2]], 8) | (0xFF << 200)},
                            k={2: 2}, mem={64: (16, packbits(MEM64[:2], 8))})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x0A, 0x26, 0x48, 0x04, 0x01]))
                self.assertEqual(m.zmm[17], model(MANTPD[1], 2, 2, False, 8))
                self.assertEqual(m.xmm[17], model(MANTPD[1], 2, 2, False, 8))
                # vgetmantpd ymm25{k3=0xA}{z}, [rcx+r8*4+64], imm2 zeroing via SIB
                m = machine(mod, zmm={25: packbits([dbits(v) for v in OLD[:4]], 8)},
                            k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, packbits(MEM64[:4], 8))})
                m.step(dec(mod, [0x62, 0x23, 0xFD, 0xAB, 0x26, 0x4C, 0x81, 0x02, 0x02]))
                self.assertEqual(m.zmm[25], model(MANTPD[2], 0xA, 4, True, 8))
                # vgetmantpd zmm31{k7=0x81}{z}, [rax], imm3 zeroing, per-qword mask
                m = machine(mod, zmm={31: packbits([dbits(v) for v in OLD[:8]], 8)},
                            k={7: 0x81}, mem={0: (64, packbits(MEM64, 8))})
                m.step(dec(mod, [0x62, 0x63, 0xFD, 0xCF, 0x26, 0x38, 0x03]))
                self.assertEqual(m.zmm[31], model(MANTPD[3], 0x81, 8, True, 8))
                # vgetmantpd every imm8[1:0], xmm16{k1=3} dest 16
                for imm in range(4):
                    m = machine(mod, zmm={16: packbits([dbits(v) for v in OLD[:2]], 8)},
                                k={1: 3}, mem={0: (16, packbits(MEM64[6:8], 8))})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x09, 0x26, 0x00, imm]))
                    self.assertEqual(m.zmm[16], packbits(MANTPD[imm][6:8], 8))
                # vreduceps xmm17{k2=5}, [rax+64], imm0x41 merging
                m = machine(mod, zmm={17: packbits([fbits(v) for v in OLD[:4]])},
                            k={2: 5}, mem={64: (16, packbits(RED32[:4]))})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x0A, 0x56, 0x48, 0x04, 0x41]))
                self.assertEqual(m.zmm[17], model(REDPS[0x41], 5, 4, False, 4))
                # vreduceps ymm25{k3=0x5A}{z}, SIB, imm0x82 zeroing
                m = machine(mod, zmm={25: packbits([fbits(v) for v in OLD[:8]])},
                            k={3: 0x5A}, regs={1: 0, 8: 0}, mem={64: (32, packbits(RED32[:8]))})
                m.step(dec(mod, [0x62, 0x23, 0x7D, 0xAB, 0x56, 0x4C, 0x81, 0x02, 0x82]))
                self.assertEqual(m.zmm[25], model(REDPS[0x82], 0x5A, 8, True, 4))
                # vreduceps zmm31{k7=0x8005}{z}, [rax], imm0 zeroing, specials
                m = machine(mod, zmm={31: packbits([fbits(v) for v in OLD])},
                            k={7: 0x8005}, mem={0: (64, packbits(RED32))})
                m.step(dec(mod, [0x62, 0x63, 0x7D, 0xCF, 0x56, 0x38, 0x00]))
                self.assertEqual(m.zmm[31], model(REDPS[0x00], 0x8005, 16, True, 4))
                # vreduceps every rounding mode imm, xmm17{k2=0xF} over specials
                for imm in (0x00, 0x41, 0x82, 0xF0):
                    m = machine(mod, zmm={17: packbits([fbits(v) for v in OLD[:4]])},
                                k={2: 0xF}, mem={64: (16, packbits(RED32[12:16]))})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x0A, 0x56, 0x48, 0x04, imm]))
                    self.assertEqual(m.zmm[17], packbits(REDPS[imm][12:16]))
                # vreducepd ymm17{k2=5}, [rax+32], imm0x41 merging
                m = machine(mod, zmm={17: packbits([dbits(v) for v in OLD[:4]], 8)},
                            k={2: 5}, mem={32: (32, packbits(RED64[:4], 8))})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x56, 0x48, 0x01, 0x41]))
                self.assertEqual(m.zmm[17], model(REDPD[0x41], 5, 4, False, 8))
                # vreducepd zmm17{k2=0xA5}, [rax+64], imm0x82 merging
                m = machine(mod, zmm={17: packbits([dbits(v) for v in OLD[:8]], 8)},
                            k={2: 0xA5}, mem={64: (64, packbits(RED64, 8))})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x4A, 0x56, 0x48, 0x01, 0x82]))
                self.assertEqual(m.zmm[17], model(REDPD[0x82], 0xA5, 8, False, 8))
                # vreducepd specials imm0 and imm0x82, zmm17{k2=0xFF}
                for imm in (0x00, 0x82):
                    m = machine(mod, zmm={17: packbits([dbits(v) for v in OLD[:8]], 8)},
                                k={2: 0xFF}, mem={64: (64, packbits(MEM64, 8))})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x4A, 0x56, 0x48, 0x01, imm]))
                    self.assertEqual(m.zmm[17], packbits(REDPSSP[imm], 8))
                # vreducepd imm0xF3 truncate, xmm16{k1=3} dest 16
                m = machine(mod, zmm={16: packbits([dbits(v) for v in OLD[:2]], 8)},
                            k={1: 3}, mem={0: (16, packbits(RED64[:2], 8))})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x09, 0x56, 0x00, 0xF3]))
                self.assertEqual(m.zmm[16], packbits(REDPD[0xF3][:2], 8))
if __name__ == "__main__":
    unittest.main()
