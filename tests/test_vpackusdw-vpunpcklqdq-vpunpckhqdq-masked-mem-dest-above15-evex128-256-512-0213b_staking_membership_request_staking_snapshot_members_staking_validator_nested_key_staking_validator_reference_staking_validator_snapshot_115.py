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

def packw(vals): return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))
def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))
def sat(v): return 0 if v < 0 else 0xFFFF if v > 0xFFFF else v

def pack_model(src, mem):
    out = []
    for base in range(0, len(src), 4):
        out += [sat(v) for v in src[base:base + 4]]
        out += [sat(v) for v in mem[base:base + 4]]
    return out

class MaskedMemDestAbove15VpackusdwVpunpckqdq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x4A, 0x2B, 0x48, 0x01], "vpackusdw", 17, ("m", 0, None, 1, 64, False), 64, 802, 7),
                    ([0x62, 0x21, 0xE5, 0xA3, 0x6C, 0x4C, 0x81, 0x01], "vpunpcklqdq", 25, ("m", 1, 8, 4, 32, False), 32, 4955, 8),
                    ([0x62, 0xE1, 0xE5, 0x0A, 0x6D, 0x48, 0x01], "vpunpckhqdq", 17, ("m", 0, None, 1, 16, False), 16, 898, 7),
                    ([0x62, 0x62, 0x7D, 0x8F, 0x2B, 0x38], "vpackusdw", 31, ("m", 0, None, 1, 0, False), 16, 15, 6),
                    ([0x62, 0xE1, 0xE5, 0x4A, 0x6C, 0x48, 0x01], "vpunpcklqdq", 17, ("m", 0, None, 1, 64, False), 64, 866, 7),
                    ([0x62, 0xE1, 0xE5, 0x4A, 0x6D, 0x48, 0x01], "vpunpckhqdq", 17, ("m", 0, None, 1, 64, False), 64, 930, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x65, 0x4A, 0x2B, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0x64), (2, 0x66), (2, 0x61), (2, 0xE5),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A), (4, 0x2C),
                                 (4, 0x6C), (4, 0x6D), (4, 0x63), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE1, 0x65, 0x4A, 0x6C, 0x48, 0x01])
                bad.append([0x62, 0xE2, 0xE5, 0x4A, 0x2B, 0x48, 0x01])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpackusdw zmm17{k2}, zmm3, [rax+64] merging, per-word mask, signed saturation
                dest = list(range(32)); srcv = [(i - 4) * 30000 for i in range(16)]; memv = [(10 - i) * 40000 for i in range(16)]
                k = 0xA5A5A5A5
                m = machine(mod, zmm={17: packw(dest), 3: packd(srcv)}, k={2: k}, mem={64: (64, packd(memv))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x4A, 0x2B, 0x48, 0x01]))
                packed = pack_model(srcv, memv)
                want = [packed[i] if (k >> i) & 1 else dest[i] for i in range(32)]
                self.assertEqual(m.zmm[17], packw(want))
                self.assertEqual(m.xmm[17], packw(want) & ((1 << 128) - 1))
                # vpunpcklqdq ymm25{k3=5}{z}, ymm19, [rcx+r8*4+32] zeroing, per-qword mask
                srcq = [100, 101, 102, 103]; memq = [200, 201, 202, 203]
                m = machine(mod, zmm={25: packq([1, 2, 3, 4]), 19: packq(srcq)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packq(memq))})
                m.step(dec(mod, [0x62, 0x21, 0xE5, 0xA3, 0x6C, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packq([100, 0, 102, 0]))
                # vpunpckhqdq xmm17{k2=1}, xmm3, [rax+16] merging, per-qword mask, upper zeroed
                m = machine(mod, zmm={17: packq([1, 2]) | (0xFF << 200), 3: packq([111, 222])}, k={2: 1}, mem={16: (16, packq([555, 666]))})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x0A, 0x6D, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([222, 2]))
                # vpackusdw xmm31{k7=3}{z}, xmm0, [rax] zeroing, saturation both ends
                m = machine(mod, zmm={31: packw([1] * 8), 0: packd([-5, 70000, 10, 20])}, k={7: 3}, mem={0: (16, packd([30, -1, 80000, 40]))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x8F, 0x2B, 0x38]))
                self.assertEqual(m.zmm[31], packw([0, 0xFFFF] + [0] * 6))
                # vpunpckhqdq zmm17{k2=0x81}, zmm3, [rax+64] merging, per-qword mask
                srcq = [1000 + i for i in range(8)]; memq = [2000 + i for i in range(8)]; destq = list(range(8))
                m = machine(mod, zmm={17: packq(destq), 3: packq(srcq)}, k={2: 0x81}, mem={64: (64, packq(memq))})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x4A, 0x6D, 0x48, 0x01]))
                hi = []
                for lane in range(4):
                    hi += [srcq[lane * 2 + 1], memq[lane * 2 + 1]]
                self.assertEqual(m.zmm[17], packq([hi[i] if (0x81 >> i) & 1 else destq[i] for i in range(8)]))
if __name__ == "__main__":
    unittest.main()
