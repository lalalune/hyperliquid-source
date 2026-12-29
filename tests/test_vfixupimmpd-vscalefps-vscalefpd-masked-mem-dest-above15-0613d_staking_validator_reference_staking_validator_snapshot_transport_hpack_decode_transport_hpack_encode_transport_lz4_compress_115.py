import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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

def pack(vals, bits):
    return sum(v << (bits * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15VfixupimmpdVscalefpsVscalefpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xED, 0xC2, 0x54, 0x48, 0x01, 0xA5], "vfixupimmpd", 17, ("m", 0, None, 1, 64, False), 64, 10818090, 8),
                    ([0x62, 0xE2, 0x6D, 0x22, 0x2C, 0x48, 0x02], "vscalefps", 17, ("m", 0, None, 1, 64, False), 32, 4690, 7),
                    ([0x62, 0xE2, 0xED, 0x02, 0x2C, 0x48, 0x04], "vscalefpd", 17, ("m", 0, None, 1, 64, False), 16, 4738, 7),
                    ([0x62, 0x22, 0x0D, 0xC7, 0x2C, 0x7C, 0x81, 0x01], "vscalefps", 31, ("m", 1, 8, 4, 64, False), 64, 7791, 8),
                    ([0x62, 0xE2, 0xF5, 0x49, 0x2C, 0x08], "vscalefpd", 17, ("m", 0, None, 1, 0, False), 64, 417, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0xED, 0xC2, 0x54, 0x48, 0x01, 0xA5]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0),
                                 (2, 0x6D), (2, 0xEC), (2, 0xEE),
                                 (3, 0x00), (3, 0x12), (3, 0xD2), (3, 0xE2),
                                 (4, 0x55), (4, 0x2C),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                # vscalefps is 0F38, not 0F3A; vfixupimmps is W=0
                bad.append([0x62, 0xE3, 0x6D, 0x02, 0x2C, 0x48, 0x02])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vfixupimmpd zmm17{k2=0xA5}{z}, zmm18, [rax+64], 0xa5
                m = machine(mod, zmm={17: pack([0xdead000000000000 + i for i in range(8)], 64), 18: pack([9221120237041090561, 9219994337134247938, 0, 4607182418800017408, 18442240474082181120, 9218868437227405312, 13830554455654793216, 4611686018427387904], 64)}, k={2: 0xA5}, mem={64: (64, pack([0x76543210] * 8, 64))})
                m.step(dec(mod, [0x62, 0xE3, 0xED, 0xC2, 0x54, 0x48, 0x01, 0xA5]))
                self.assertEqual(m.zmm[17], 6703903964971298549787012499102923063759374293763974886847018806598429372814849227240449543939238581267939316958262250011937737480371834194846238008934400)
                # vscalefps ymm17{k2=0x5A}, ymm18, [rax+64]: floor, NaN/inf/zero lanes, merging
                m = machine(mod, zmm={17: pack([0xdead0000 + i for i in range(8)], 32), 18: pack([1065353216, 3212836864, 0, 2139095040, 2143289345, 1065353216, 8388608, 1], 32)}, k={2: 0x5A}, mem={64: (32, pack([1073741824, 3217031168, 2139095040, 4286578688, 1073741824, 2139095041, 3267887104, 1120403456], 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x22, 0x2C, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], 100719117116411425383410346869747257010360475041674684412094190623155045597184)
                self.assertEqual(m.xmm[17], 100719117116411425383410346869747257010360475041674684412094190623155045597184 & ((1 << 128) - 1))
                # vscalefpd xmm17{k2=3}{z}, xmm18, [rax+64]
                m = machine(mod, zmm={17: pack([0xdead000000000000] * 2, 64), 18: pack([4607182418800017408, 4503599627370496], 64)}, k={2: 3}, mem={64: (16, pack([4609434218613702656, 13861516703092965376], 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x02, 0x2C, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], 4611686018427387904)
                # vscalefps zmm31{k7=0x8001}{z}, zmm30, [rcx+r8*4+64]: overflow/underflow, zeroing via SIB
                m = machine(mod, zmm={31: pack([0xdead0000] * 16, 32), 30: pack([2139095039, 8388608, 3, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216], 32)}, k={7: 0x8001}, regs={1: 0, 8: 0}, mem={64: (64, pack([1073741824, 3238002688, 3212836864, 1120403456, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32))})
                m.step(dec(mod, [0x62, 0x22, 0x0D, 0xC7, 0x2C, 0x7C, 0x81, 0x01]))
                self.assertEqual(m.zmm[31], 3325764857622480139933400731976840738652108318779753826115024029985671937147149347761402413803118623665300871073601032145364732650619559342181786169901056)
if __name__ == "__main__":
    unittest.main()
