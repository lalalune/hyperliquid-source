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

def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

SRC = [0xFFFFFFFF, 0x40000000, 1, 0x12345678, 0x80000000, 0x7FFFFFFF, 0xDEADBEEF, 0x00000002,
       0xF0F0F0F0, 0x0F0F0F0F, 0xAAAA5555, 0x5555AAAA, 0x80000001, 0xFFFFFFFE, 3, 0xC0000000]

def shift_model(kind, raw, count):
    if kind == 0:
        return (raw << count) & 0xFFFFFFFF if count < 32 else 0
    if kind == 1:
        return raw >> count if count < 32 else 0
    signed = raw - (1 << 32) if raw >> 31 else raw
    return (signed >> count) & 0xFFFFFFFF

class MaskedMemImm8DestAbove15VpslldVpsrldVpsrad(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0x75, 0x02, 0x72, 0x70, 0x04, 0x03], "vpslld", 17, ("m", 0, None, 1, 64, False), 16, 770, 8),
                    ([0x62, 0xB1, 0x35, 0xA3, 0x72, 0x54, 0x81, 0x02, 0x05], "vpsrld", 25, ("m", 1, 8, 4, 64, False), 32, 1371, 9),
                    ([0x62, 0xF1, 0x05, 0xC7, 0x72, 0x20, 0x1F], "vpsrad", 31, ("m", 0, None, 1, 0, False), 64, 8111, 7),
                    ([0x62, 0xF1, 0x7D, 0x01, 0x72, 0x30, 0x00], "vpslld", 16, ("m", 0, None, 1, 0, False), 16, 1, 7),
                    ([0x62, 0xF1, 0x75, 0x22, 0x72, 0x60, 0x01, 0x03], "vpsrad", 17, ("m", 0, None, 1, 32, False), 32, 914, 8),
                    ([0x62, 0xF1, 0x75, 0x42, 0x72, 0x70, 0x01, 0x03], "vpslld", 17, ("m", 0, None, 1, 64, False), 64, 802, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xF1, 0x75, 0x02, 0x72, 0x70, 0x04, 0x03]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0x71), (1, 0xF2), (1, 0xF0), (1, 0xF9), (1, 0xF5),
                                 (2, 0xF5), (2, 0x74), (2, 0x76), (2, 0x71),
                                 (3, 0x00), (3, 0x0A), (3, 0x12), (3, 0x62),
                                 (4, 0x71), (4, 0x73),
                                 (5, 0x78), (5, 0x68), (5, 0x58), (5, 0x48), (5, 0x00), (5, 0xF0)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpslld xmm17{k2=5}, [rax+64], 3 merging, upper zeroed
                dest = [100, 101, 102, 103]
                m = machine(mod, zmm={17: packd(dest) | (0xFF << 200)}, k={2: 5}, mem={64: (16, packd(SRC[:4]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x02, 0x72, 0x70, 0x04, 0x03]))
                want = [shift_model(0, SRC[i], 3) if (5 >> i) & 1 else dest[i] for i in range(4)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want))
                # vpsrld ymm25{k3=0x5A}{z}, [rcx+r8*4+64], 5 zeroing via SIB
                m = machine(mod, zmm={25: packd([1] * 8)}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={64: (32, packd(SRC[:8]))})
                m.step(dec(mod, [0x62, 0xB1, 0x35, 0xA3, 0x72, 0x54, 0x81, 0x02, 0x05]))
                want = [shift_model(1, SRC[i], 5) if (0x5A >> i) & 1 else 0 for i in range(8)]
                self.assertEqual(m.zmm[25], packd(want))
                # vpsrad zmm31{k7=0x8001}{z}, [rax], 31 zeroing, sign fill
                m = machine(mod, zmm={31: packd([1] * 16)}, k={7: 0x8001}, mem={0: (64, packd(SRC))})
                m.step(dec(mod, [0x62, 0xF1, 0x05, 0xC7, 0x72, 0x20, 0x1F]))
                want = [shift_model(2, SRC[i], 31) if (0x8001 >> i) & 1 else 0 for i in range(16)]
                self.assertEqual(m.zmm[31], packd(want))
                # vpsrad ymm17{k2=0xA5}, [rax+32], 3 merging arithmetic
                dest = [2000 + i for i in range(8)]
                m = machine(mod, zmm={17: packd(dest)}, k={2: 0xA5}, mem={32: (32, packd(SRC[:8]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x22, 0x72, 0x60, 0x01, 0x03]))
                want = [shift_model(2, SRC[i], 3) if (0xA5 >> i) & 1 else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], packd(want))
                # vpslld xmm17{k2=5}, [rax+64], 32 merging: count above 31 gives zero
                m = machine(mod, zmm={17: packd(dest[:4])}, k={2: 5}, mem={64: (16, packd(SRC[:4]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x02, 0x72, 0x70, 0x04, 0x20]))
                self.assertEqual(m.zmm[17], packd([0, 2001, 0, 2003]))
                # vpsrad xmm17{k2=0xF}, [rax+64], 255: sign fill
                m = machine(mod, zmm={17: packd(dest[:4])}, k={2: 0xF}, mem={64: (16, packd(SRC[:4]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x02, 0x72, 0x60, 0x04, 0xFF]))
                want = [shift_model(2, SRC[i], 255) for i in range(4)]
                self.assertEqual(m.zmm[17], packd(want))
if __name__ == "__main__":
    unittest.main()
