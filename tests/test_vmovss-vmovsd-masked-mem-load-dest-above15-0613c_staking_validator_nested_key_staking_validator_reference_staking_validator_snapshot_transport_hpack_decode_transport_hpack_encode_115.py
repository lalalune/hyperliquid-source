import sys, unittest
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

class MaskedMemLoadDestAbove15MovssMovsd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7E, 0x0A, 0x10, 0x48, 0x01], "vmovss", 17, ("m", 0, None, 1, 4, False), 4, 2, 7),
                    ([0x62, 0x21, 0x7E, 0x8F, 0x10, 0x7C, 0x81, 0x02], "vmovss", 31, ("m", 1, 8, 4, 8, False), 4, 15, 8),
                    ([0x62, 0xE1, 0xFF, 0x0A, 0x10, 0x48, 0x01], "vmovsd", 17, ("m", 0, None, 1, 8, False), 8, 18, 7),
                    ([0x62, 0xE1, 0xFF, 0x89, 0x10, 0x00], "vmovsd", 16, ("m", 0, None, 1, 0, False), 8, 25, 6),
                    ([0x62, 0xE1, 0x7E, 0x09, 0x10, 0x00], "vmovss", 16, ("m", 0, None, 1, 0, False), 4, 1, 6),
                    ([0x62, 0x21, 0xFF, 0x8F, 0x10, 0x7C, 0x81, 0x02], "vmovsd", 31, ("m", 1, 8, 4, 16, False), 8, 31, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7E, 0x0A, 0x10, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE5), (1, 0xE0),
                                 (2, 0x6E), (2, 0xFE), (2, 0x7F), (2, 0x7A), (2, 0x7D),
                                 (3, 0x08), (3, 0x2A), (3, 0x4A), (3, 0x1A), (3, 0x02), (3, 0x88),
                                 (4, 0x11), (4, 0x00),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vmovss xmm17{k2=1}, [rax+4] load NaN payload verbatim, upper zeroed
                m = machine(mod, zmm={17: (0xFF << 200) | 0xDEADBEEFCAFEBABE}, k={2: 1},
                            mem={4: (4, 0x7FC01234)})
                m.step(dec(mod, [0x62, 0xE1, 0x7E, 0x0A, 0x10, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], 0x7FC01234)
                self.assertEqual(m.xmm[17], 0x7FC01234)
                # vmovss xmm31{k7=0}{z}, [rcx+r8*4+8] zeroing via SIB
                m = machine(mod, zmm={31: 0x123456789ABCDEF0}, k={7: 0},
                            regs={1: 0, 8: 0}, mem={8: (4, 0x3F800000)})
                m.step(dec(mod, [0x62, 0x21, 0x7E, 0x8F, 0x10, 0x7C, 0x81, 0x02]))
                self.assertEqual(m.zmm[31], 0)
                # vmovsd xmm17{k2=2} merging, mask bit0 clear keeps old low64 only
                m = machine(mod, zmm={17: (0xAA << 100) | 0x3FF0000000000000}, k={2: 2},
                            mem={8: (8, 0x7FF8000000001234)})
                m.step(dec(mod, [0x62, 0xE1, 0xFF, 0x0A, 0x10, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], 0x3FF0000000000000)
                # vmovsd xmm16{k1=1}{z}, [rax] load despite z, NaN payload verbatim
                m = machine(mod, zmm={16: 0xFFFFFFFFFFFFFFFF}, k={1: 1},
                            mem={0: (8, 0x7FF8000000001234)})
                m.step(dec(mod, [0x62, 0xE1, 0xFF, 0x89, 0x10, 0x00]))
                self.assertEqual(m.zmm[16], 0x7FF8000000001234)
                # vmovss xmm16{k1=0}, [rax] merging keeps old low32 only
                m = machine(mod, zmm={16: (0xBB << 64) | 0xDEADBEEFCAFEBABE}, k={1: 0},
                            mem={0: (4, 0x3F800000)})
                m.step(dec(mod, [0x62, 0xE1, 0x7E, 0x09, 0x10, 0x00]))
                self.assertEqual(m.zmm[16], 0xCAFEBABE)
                # vmovsd xmm31{k7=3}{z}, [rcx+r8*4+16] load via SIB
                m = machine(mod, zmm={31: 0x1111111111111111}, k={7: 3},
                            regs={1: 0, 8: 0}, mem={16: (8, 0x4000000000000000)})
                m.step(dec(mod, [0x62, 0x21, 0xFF, 0x8F, 0x10, 0x7C, 0x81, 0x02]))
                self.assertEqual(m.zmm[31], 0x4000000000000000)
if __name__ == "__main__":
    unittest.main()
