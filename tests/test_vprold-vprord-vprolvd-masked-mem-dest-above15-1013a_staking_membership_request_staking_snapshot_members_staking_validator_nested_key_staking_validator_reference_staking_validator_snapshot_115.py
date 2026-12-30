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

def pack(vals): return sum(v << (64 * i) for i, v in enumerate(vals))
SRC = [0xF0F0F0F0F0F0F0F0 ^ (i * 0x1111111111111111) for i in range(8)]
MEM = [0x0FF00FF00FF00FF0 ^ (i * 0x0101010101010101) for i in range(8)]
OLD = [0xA5A5A5A5A5A5A5A5 ^ (i * 0x0101010101010101) for i in range(8)]
def dw(vals): return [x for q in vals for x in (q & 0xFFFFFFFF, q >> 32)]
def rol(a, c):
    c &= 31
    return a if not c else ((a << c) | (a >> (32 - c))) & 0xFFFFFFFF
def ror(a, c):
    c &= 31
    return a if not c else ((a >> c) | (a << (32 - c))) & 0xFFFFFFFF
def model(kind, mask, width, zero, imm=0):
    sv, mv, ov = dw(SRC), dw(MEM), dw(OLD); out = 0
    for i in range(width // 4):
        if (mask >> i) & 1:
            v = rol(mv[i], imm) if kind == 0 else ror(mv[i], imm) if kind == 1 else rol(sv[i], mv[i])
        elif zero: v = 0
        else: v = ov[i]
        out |= v << (32 * i)
    return out

class MaskedMemDestAbove15VproldVprordVprolvd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0x75, 0x02, 0x72, 0x48, 0x04, 0x05], "vprold", 17, ("m", 0, None, 1, 64, False), 16, 2 | 5 << 8, 8),
                    ([0x62, 0xB1, 0x35, 0xA3, 0x72, 0x44, 0x81, 0x02, 0x09], "vprord", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64 | 9 << 8, 9),
                    ([0x62, 0x62, 0x0D, 0xC7, 0x15, 0x38], "vprolvd", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 30 << 8, 6),
                    ([0x62, 0xF1, 0x7D, 0x01, 0x72, 0x08, 0x1F], "vprold", 16, ("m", 0, None, 1, 0, False), 16, 1 | 31 << 8, 7),
                    ([0x62, 0xF1, 0x75, 0x22, 0x72, 0x40, 0x01, 0x00], "vprord", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64, 8),
                    ([0x62, 0xE2, 0x55, 0x4A, 0x15, 0x48, 0x01], "vprolvd", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xF1, 0x75, 0x02, 0x72, 0x48, 0x04, 0x05]
                bad = []
                for idx, val in [(1, 0xF0), (1, 0xF2), (1, 0xE1), (1, 0x71),
                                 (2, 0xF5), (2, 0x71), (2, 0x74), (2, 0x76), (2, 0x77),
                                 (3, 0x12), (3, 0x00), (3, 0x62), (3, 0x0A),
                                 (4, 0x73), (4, 0x15), (5, 0x58), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                vbase = [0x62, 0x62, 0x0D, 0xC7, 0x15, 0x38]
                for idx, val in [(1, 0x72), (1, 0x61), (1, 0x63), (1, 0x60),
                                 (2, 0x8D), (2, 0x09), (2, 0x0C), (2, 0x0E), (2, 0x0F),
                                 (3, 0xD7), (3, 0xC0), (3, 0xE7),
                                 (4, 0x14), (4, 0x72), (5, 0xF8)]:
                    b = list(vbase); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vprold xmm17{k2=0x5}, [rax+64], 5 merging, upper zeroed
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200)},
                            k={2: 0x5}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x02, 0x72, 0x48, 0x04, 0x05]))
                self.assertEqual(m.zmm[17], model(0, 0x5, 16, False, 5))
                self.assertEqual(m.xmm[17], model(0, 0x5, 16, False, 5))
                # vprord ymm25{k3=0xA}{z}, SIB mem, 9 zeroing
                m = machine(mod, zmm={25: pack(OLD[:4])},
                            k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xB1, 0x35, 0xA3, 0x72, 0x44, 0x81, 0x02, 0x09]))
                self.assertEqual(m.zmm[25], model(1, 0xA, 32, True, 9))
                # vprolvd zmm31{k7=0xA5A5}{z}, zmm30, [rax] zeroing
                m = machine(mod, zmm={31: pack(OLD), 30: pack(SRC)},
                            k={7: 0xA5A5}, mem={0: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0xC7, 0x15, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5A5, 64, True))
                # vprold xmm16{k1=0x3}, [rax], 31 merging dest16
                m = machine(mod, zmm={16: pack(OLD[:2])},
                            k={1: 0x3}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xF1, 0x7D, 0x01, 0x72, 0x08, 0x1F]))
                self.assertEqual(m.zmm[16], model(0, 0x3, 16, False, 31))
                # vprord ymm17{k2=0x5}, [rax+32], 0 merging
                m = machine(mod, zmm={17: pack(OLD[:4])},
                            k={2: 0x5}, mem={32: (32, pack(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x22, 0x72, 0x40, 0x01, 0x00]))
                self.assertEqual(m.zmm[17], model(1, 0x5, 32, False, 0))
                # vprolvd zmm17{k2=0x85A5}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: pack(OLD), 5: pack(SRC)},
                            k={2: 0x85A5}, mem={64: (64, pack(MEM))})
                m.step(dec(mod, [0x62, 0xE2, 0x55, 0x4A, 0x15, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x85A5, 64, False))
                # vprolvd zmm20{k5}, zmm21, rip-rel mem decode
                row = dec(mod, [0x62, 0xE2, 0x55, 0x45, 0x15, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vprolvd", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
