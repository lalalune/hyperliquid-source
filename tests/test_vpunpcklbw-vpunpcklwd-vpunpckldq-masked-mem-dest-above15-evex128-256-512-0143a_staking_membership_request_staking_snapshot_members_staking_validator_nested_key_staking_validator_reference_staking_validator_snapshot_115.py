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

def packb(vals): return sum((v & 0xFF) << (8 * i) for i, v in enumerate(vals))
def packw(vals): return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))
def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def unpacklo(src, mem, per128):
    out = []
    for base in range(0, len(src), per128):
        for j in range(per128 // 2):
            out.append(src[base + j]); out.append(mem[base + j])
    return out

class MaskedMemDestAbove15Vpunpckl(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x65, 0x4A, 0x60, 0x48, 0x01], "vpunpcklbw", 17, ("m", 0, None, 1, 64, False), 64, 802, 7),
                    ([0x62, 0x21, 0x65, 0xA3, 0x61, 0x4C, 0x81, 0x01], "vpunpcklwd", 25, ("m", 1, 8, 4, 32, False), 32, 4955, 8),
                    ([0x62, 0xE1, 0x65, 0x0A, 0x62, 0x48, 0x01], "vpunpckldq", 17, ("m", 0, None, 1, 16, False), 16, 898, 7),
                    ([0x62, 0x61, 0x7D, 0x8F, 0x60, 0x38], "vpunpcklbw", 31, ("m", 0, None, 1, 0, False), 16, 15, 6),
                    ([0x62, 0xE1, 0x65, 0x4A, 0x61, 0x48, 0x01], "vpunpcklwd", 17, ("m", 0, None, 1, 64, False), 64, 866, 7),
                    ([0x62, 0xE1, 0x65, 0x4A, 0x62, 0x48, 0x01], "vpunpckldq", 17, ("m", 0, None, 1, 64, False), 64, 930, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x65, 0x4A, 0x60, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE3), (1, 0xE0), (2, 0x64),
                                 (2, 0x66), (2, 0x61), (2, 0xE5), (3, 0x48),
                                 (3, 0x5A), (3, 0x6A), (4, 0x63), (4, 0x6C),
                                 (4, 0x59), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpunpcklbw zmm17{k2}, zmm3, [rax+64] merging, per-byte mask
                dest = list(range(64)); srcv = [100 + i for i in range(64)]; memv = [200 - i for i in range(64)]
                k = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: packb(dest), 3: packb(srcv)}, k={2: k}, mem={64: (64, packb(memv))})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x4A, 0x60, 0x48, 0x01]))
                lo = unpacklo(srcv, memv, 16)
                want = [lo[i] if (k >> i) & 1 else dest[i] for i in range(64)]
                self.assertEqual(m.zmm[17], packb(want))
                self.assertEqual(m.xmm[17], packb(want) & ((1 << 128) - 1))
                # vpunpcklwd ymm25{k3=5}{z}, ymm19, [rcx+r8*4+32] zeroing, per-word mask
                srcw = [1000 + i for i in range(16)]; memw = [60000 + i for i in range(16)]
                m = machine(mod, zmm={25: packw(list(range(16))), 19: packw(srcw)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packw(memw))})
                m.step(dec(mod, [0x62, 0x21, 0x65, 0xA3, 0x61, 0x4C, 0x81, 0x01]))
                low = unpacklo(srcw, memw, 8)
                self.assertEqual(m.zmm[25], packw([low[i] if (5 >> i) & 1 else 0 for i in range(16)]))
                # vpunpckldq xmm17{k2=3}, xmm3, [rax+16] merging, per-dword mask, upper zeroed
                srcd = [111, 222, 333, 444]; memd = [555, 666, 777, 888]; destd = [1, 2, 3, 4]
                m = machine(mod, zmm={17: packd(destd) | (0xFF << 200), 3: packd(srcd)}, k={2: 3}, mem={16: (16, packd(memd))})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x0A, 0x62, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packd([111, 555, 3, 4]))
                # vpunpcklbw xmm31{k7=3}{z}, xmm0, [rax] zeroing
                m = machine(mod, zmm={31: packb([1] * 16), 0: packb(list(range(16)))}, k={7: 3}, mem={0: (16, packb([100 + i for i in range(16)]))})
                m.step(dec(mod, [0x62, 0x61, 0x7D, 0x8F, 0x60, 0x38]))
                self.assertEqual(m.zmm[31], packb([0, 100] + [0] * 14))
                # vpunpckldq zmm17{k2=0x8001}, zmm3, [rax+64] merging, per-dword mask
                srcq = [1000 + i for i in range(16)]; memq = [2000 + i for i in range(16)]; destq = list(range(16))
                m = machine(mod, zmm={17: packd(destq), 3: packd(srcq)}, k={2: 0x8001}, mem={64: (64, packd(memq))})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x4A, 0x62, 0x48, 0x01]))
                lod = unpacklo(srcq, memq, 4)
                self.assertEqual(m.zmm[17], packd([lod[i] if (0x8001 >> i) & 1 else destq[i] for i in range(16)]))
if __name__ == "__main__":
    unittest.main()
