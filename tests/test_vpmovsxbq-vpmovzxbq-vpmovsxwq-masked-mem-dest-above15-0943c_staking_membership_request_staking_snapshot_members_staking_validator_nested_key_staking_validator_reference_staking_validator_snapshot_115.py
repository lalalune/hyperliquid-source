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
MEM = [0x80FF7F8180FF7F81 ^ (i * 0x0101010101010101) for i in range(8)]
OLD = [0xA5A5A5A5A5A5A5A5 ^ (i * 0x0101010101010101) for i in range(8)]
def model(kind, mask, width, zero):
    dest_elem = (8, 8, 8)[kind]; src_elem = (1, 1, 2)[kind]
    ebits = 8 * dest_elem; sebits = 8 * src_elem
    emask = (1 << ebits) - 1; smask = (1 << sebits) - 1
    mv, ov = pack(MEM), pack(OLD); out = 0
    for i in range(width // dest_elem):
        if (mask >> i) & 1:
            a = mv >> (sebits * i) & smask
            v = ((a - (1 << sebits) if a >> (sebits - 1) else a) if kind != 1 else a) & emask
        elif zero: v = 0
        else: v = ov >> (ebits * i) & emask
        out |= v << (ebits * i)
    return out

class MaskedMemDestAbove15VpmovsxbqVpmovzxbqVpmovsxwq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x22, 0x48, 0x10], "vpmovsxbq", 17, ("m", 0, None, 1, 32, False), 16, 2, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x32, 0x4C, 0x81, 0x08], "vpmovzxbq", 25, ("m", 1, 8, 4, 32, False), 32, 3 | 8 | 16 | 64, 8),
                    ([0x62, 0x62, 0x7D, 0xCF, 0x24, 0x38], "vpmovsxwq", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x22, 0x00], "vpmovsxbq", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x32, 0x48, 0x08], "vpmovzxbq", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 64, 7),
                    ([0x62, 0xE2, 0x7D, 0x4A, 0x24, 0x48, 0x04], "vpmovsxwq", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x22, 0x48, 0x10]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x79),
                                 (2, 0xFD), (2, 0x75),
                                 (3, 0x1A), (3, 0x02), (3, 0x6A), (3, 0x08),
                                 (4, 0x20), (4, 0x21), (4, 0x23), (4, 0x33), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmovsxbq xmm17{k2=0x2}, [rax+32] merging, upper zeroed
                m = machine(mod, zmm={17: pack(OLD[:2]) | (0xFF << 200)},
                            k={2: 0x2}, mem={32: (2, pack(MEM[:1]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x22, 0x48, 0x10]))
                self.assertEqual(m.zmm[17], model(0, 0x2, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x2, 16, False))
                # vpmovzxbq ymm25{k3=0xA}{z}, SIB mem zeroing
                m = machine(mod, zmm={25: pack(OLD[:4])},
                            k={3: 0xA}, regs={1: 0, 8: 0}, mem={32: (4, pack(MEM[:1]))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x32, 0x4C, 0x81, 0x08]))
                self.assertEqual(m.zmm[25], model(1, 0xA, 32, True))
                # vpmovsxwq zmm31{k7=0xA5}{z}, [rax] zeroing
                m = machine(mod, zmm={31: pack(OLD)},
                            k={7: 0xA5}, mem={0: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xCF, 0x24, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 64, True))
                # vpmovsxbq xmm16{k1=0x1}, [rax] merging dest16
                m = machine(mod, zmm={16: pack(OLD[:2])},
                            k={1: 0x1}, mem={0: (2, pack(MEM[:1]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x09, 0x22, 0x00]))
                self.assertEqual(m.zmm[16], model(0, 0x1, 16, False))
                # vpmovzxbq ymm17{k2=0xC}, [rax+32] merging
                m = machine(mod, zmm={17: pack(OLD[:4])},
                            k={2: 0xC}, mem={32: (4, pack(MEM[:1]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x32, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], model(1, 0xC, 32, False))
                # vpmovsxwq zmm17{k2=0x5A}, [rax+64] merging
                m = machine(mod, zmm={17: pack(OLD)},
                            k={2: 0x5A}, mem={64: (16, pack(MEM[:2]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x24, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(2, 0x5A, 64, False))
                # vpmovsxbq zmm20{k5}, rip-rel mem decode
                row = dec(mod, [0x62, 0xE2, 0x7D, 0x4D, 0x22, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpmovsxbq", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
