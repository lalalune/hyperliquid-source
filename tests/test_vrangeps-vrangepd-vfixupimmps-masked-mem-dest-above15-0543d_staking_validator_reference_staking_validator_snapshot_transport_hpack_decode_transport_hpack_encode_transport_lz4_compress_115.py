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

class MaskedMemDestAbove15VrangepsVrangepdVfixupimmps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x6D, 0x02, 0x50, 0x48, 0x04, 0x02], "vrangeps", 17, ("m", 0, None, 1, 64, False), 16, 135682, 8),
                    ([0x62, 0x23, 0xAD, 0xA3, 0x50, 0x4C, 0x81, 0x02, 0x05], "vrangepd", 25, ("m", 1, 8, 4, 64, False), 32, 334427, 9),
                    ([0x62, 0x63, 0x0D, 0xC7, 0x54, 0x38, 0xA5], "vfixupimmps", 31, ("m", 0, None, 1, 0, False), 64, 10821295, 7),
                    ([0x62, 0xE3, 0x7D, 0x09, 0x50, 0x00, 0x00], "vrangeps", 16, ("m", 0, None, 1, 0, False), 16, 1, 7),
                    ([0x62, 0xE3, 0xED, 0x02, 0x50, 0x48, 0x02, 0x0F], "vrangepd", 17, ("m", 0, None, 1, 32, False), 16, 987714, 8),
                    ([0x62, 0xE3, 0x6D, 0x22, 0x54, 0x48, 0x02, 0x00], "vfixupimmps", 17, ("m", 0, None, 1, 64, False), 32, 4754, 8),
                    ([0x62, 0xE3, 0x6D, 0x42, 0x50, 0x48, 0x01, 0x03], "vrangeps", 17, ("m", 0, None, 1, 64, False), 64, 201250, 8),
                    ([0x62, 0xE3, 0xED, 0xC2, 0x50, 0x48, 0x01, 0x0A], "vrangepd", 17, ("m", 0, None, 1, 64, False), 64, 660074, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x6D, 0x02, 0x50, 0x48, 0x04, 0x02]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0),
                                 (2, 0x6C), (2, 0x6E), (2, 0x69),
                                 (3, 0x00), (3, 0x12), (3, 0x62),
                                 (4, 0x51), (4, 0x55),
                                 (5, 0xC8), (5, 0xF8), (7, 0x12), (7, 0xF0)]:
                    b = list(base); b[idx] = val; bad.append(b)
                # vfixupimmpd (W=1, opcode 54) is a separate variant
                bad.append([0x62, 0xE3, 0xED, 0x02, 0x54, 0x48, 0x04, 0x02])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vrangeps xmm17{k2=5}, xmm18, [rax+64], 2: min-abs, src1 sign, merging
                m = machine(mod, zmm={17: pack([3735879680, 3735879681, 3735879682, 3735879683], 32) | (0xFF << 200), 18: pack([1073741824, 3212836864, 2143289345, 0], 32)}, k={2: 5}, mem={64: (16, pack([3212836864, 1073741824, 1065353216, 2147483648], 32))})
                m.step(dec(mod, [0x62, 0xE3, 0x6D, 0x02, 0x50, 0x48, 0x04, 0x02]))
                self.assertEqual(m.zmm[17], 295986882678114634646874848944598286336)
                self.assertEqual(m.xmm[17], 295986882678114634646874848944598286336)
                # vrangepd ymm25{k3=0xA}{z}, ymm26, [rcx+r8*4+64], 5: max, result sign, zeroing via SIB
                m = machine(mod, zmm={25: pack([0xdead000000000000] * 4, 64), 26: pack([4607182418800017408, 13830554455654793216, 9218868437227405312, 0], 64)}, k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, pack([13830554455654793216, 4611686018427387904, 4607182418800017408, 9223372036854775808], 64))})
                m.step(dec(mod, [0x62, 0x23, 0xAD, 0xA3, 0x50, 0x4C, 0x81, 0x02, 0x05]))
                self.assertEqual(m.zmm[25], 85070591730234615865843651857942052864)
                # vfixupimmps zmm31{k7=0x8001}{z}, zmm30, [rax], 0xA5: table 0x76543210, zeroing
                m = machine(mod, zmm={31: pack([3735879680, 3735879681, 3735879682, 3735879683, 3735879684, 3735879685, 3735879686, 3735879687, 3735879688, 3735879689, 3735879690, 3735879691, 3735879692, 3735879693, 3735879694, 3735879695], 32), 30: pack([2143289345, 2139095041, 0, 2147483648, 1065353216, 4286578688, 2139095040, 3212836864, 1073741824, 1, 2147483649, 4290847557, 1056964608, 3204448256, 2139095039, 4286578687], 32)}, k={7: 0x8001}, mem={0: (64, pack([0x76543210] * 16, 32))})
                m.step(dec(mod, [0x62, 0x63, 0x0D, 0xC7, 0x54, 0x38, 0xA5]))
                self.assertEqual(m.zmm[31], 13381620805079427964613919480631225334261632684224048859407695112776994959702309580362808137428296194432824764713465570285680144759579486802007024521248768)
                # vrangeps zmm17{k2=0xA5A5}, zmm18, [rax+64], 0x0F: max-abs, sign set, NaN/inf/zero/denormal lanes, merging
                m = machine(mod, zmm={17: pack([3735879680, 3735879681, 3735879682, 3735879683, 3735879684, 3735879685, 3735879686, 3735879687, 3735879688, 3735879689, 3735879690, 3735879691, 3735879692, 3735879693, 3735879694, 3735879695], 32), 18: pack([0, 2147483648, 1065353216, 3212836864, 2139095040, 4286578688, 2143289345, 2139095041, 4290847557, 1, 2147483649, 1073741824, 3221225472, 2139095039, 4286578687, 1056964608], 32)}, k={2: 0xA5A5}, mem={64: (64, pack([2147483648, 0, 3212836864, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 1065353216, 2147483648, 0, 3221225472, 1073741824, 2139095040, 4286578688, 3204448256], 32))})
                m.step(dec(mod, [0x62, 0xE3, 0x6D, 0x42, 0x50, 0x48, 0x01, 0x0F]))
                self.assertEqual(m.zmm[17], 10003481700445991586394549066874260516642272156722935530763514139381161583379163700771159185248226910748796618590095788715919628721489897053022060242010112)
                # vfixupimmps ymm17{k2=0x5A}, ymm18, [rax+64], 0: per-lane table responses, merging
                m = machine(mod, zmm={17: pack([3203334144, 3203334145, 3203334146, 3203334147, 3203334148, 3203334149, 3203334150, 3203334151], 32), 18: pack([2143289345, 2139095041, 0, 2147483648, 1065353216, 4286578688, 2139095040, 3212836864], 32)}, k={2: 0x5A}, mem={64: (32, pack([286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224], 32))})
                m.step(dec(mod, [0x62, 0xE3, 0x6D, 0x22, 0x54, 0x48, 0x02, 0x00]))
                self.assertEqual(m.zmm[17], 86361717881502247654013475103225118142284090102257246983422177595295024480256)
                # vrangepd zmm17{k2=0x5A}{z}, zmm18, [rax+64], 0x0A: min-abs, sign zeroed, NaN lanes, zeroing
                m = machine(mod, zmm={17: pack([0xdead000000000000] * 8, 64), 18: pack([0, 9223372036854775808, 4607182418800017408, 13830554455654793216, 9221120237041090561, 9218868437227405313, 18442560730055683021, 1], 64)}, k={2: 0x5A}, mem={64: (64, pack([9223372036854775808, 0, 13830554455654793216, 4607182418800017408, 4607182418800017408, 4607182418800017408, 4607182418800017408, 9223372036854775808], 64))})
                m.step(dec(mod, [0x62, 0xE3, 0xED, 0xC2, 0x50, 0x48, 0x01, 0x0A]))
                self.assertEqual(m.zmm[17], 726762617593247378723161231917157855248649054202831352591279443558028024166461112129280296958090513566997147867651289424169364577320960)
if __name__ == "__main__":
    unittest.main()
