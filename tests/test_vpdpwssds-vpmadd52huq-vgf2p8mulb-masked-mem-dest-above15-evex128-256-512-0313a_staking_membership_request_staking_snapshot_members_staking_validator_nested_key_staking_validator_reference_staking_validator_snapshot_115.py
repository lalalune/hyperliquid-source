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
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))
def wssds_model(old, src, mem):
    out = []
    for i, o in enumerate(old):
        total = o + sum(src[2 * i + j] * mem[2 * i + j] for j in range(2))
        out.append(max(-(1 << 31), min((1 << 31) - 1, total)) & 0xFFFFFFFF)
    return out
def madd_model(old, src, mem):
    return [(o + (((s & ((1 << 52) - 1)) * (t & ((1 << 52) - 1))) >> 52)) & 0xFFFFFFFFFFFFFFFF
            for o, s, t in zip(old, src, mem)]
def gf_mul(a, b):
    r = 0
    for i in range(8):
        if b >> i & 1: r ^= a << i
    for i in range(14, 7, -1):
        if r >> i & 1: r ^= 0x11B << (i - 8)
    return r

class MaskedMemDestAbove15VpdpwssdsVpmadd52huqVgf2p8mulb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x4A, 0x53, 0x48, 0x01], "vpdpwssds", 17, ("m", 0, None, 1, 64, False), 64, 802, 7),
                    ([0x62, 0x22, 0xE5, 0xA3, 0xB5, 0x4C, 0x81, 0x01], "vpmadd52huq", 25, ("m", 1, 8, 4, 32, False), 32, 4955, 8),
                    ([0x62, 0xE2, 0x65, 0x0A, 0xCF, 0x48, 0x01], "vgf2p8mulb", 17, ("m", 0, None, 1, 16, False), 16, 898, 7),
                    ([0x62, 0x62, 0x7D, 0x8F, 0xCF, 0x38], "vgf2p8mulb", 31, ("m", 0, None, 1, 0, False), 16, 143, 6),
                    ([0x62, 0xE2, 0xE5, 0x4A, 0xB5, 0x48, 0x01], "vpmadd52huq", 17, ("m", 0, None, 1, 64, False), 64, 866, 7),
                    ([0x62, 0xE2, 0x65, 0x4A, 0xCF, 0x48, 0x01], "vgf2p8mulb", 17, ("m", 0, None, 1, 64, False), 64, 930, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x65, 0x4A, 0x53, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0x64), (2, 0xE5), (2, 0x61), (2, 0x66),
                                 (3, 0x48), (3, 0x5A), (3, 0xEA), (4, 0x50),
                                 (4, 0x52), (4, 0xB5), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpdpwssds zmm17{k2=0xA5A5}, zmm3, [rax+64] merging, saturation both ends
                dest = [1000 * i - 5000 for i in range(16)]; dest[0] = 1 << 30; dest[2] = -(1 << 30)
                srcw = [30000 - i * 1000 for i in range(32)]; memw = [-20000 + i * 700 for i in range(32)]
                srcw[0] = srcw[1] = 32767; memw[0] = memw[1] = 32767
                srcw[4] = srcw[5] = 32767; memw[4] = memw[5] = -32768
                k = 0xA5A5
                m = machine(mod, zmm={17: packd(dest), 3: packw(srcw)}, k={2: k}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x4A, 0x53, 0x48, 0x01]))
                comp = wssds_model(dest, srcw, memw)
                want = [comp[i] if (k >> i) & 1 else dest[i] & 0xFFFFFFFF for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vpmadd52huq ymm25{k3=5}{z}, ymm19, [rcx+r8*4+32] zeroing per qword
                destq = [0x123456789ABCDEF * i + 7 for i in range(4)]
                srcq = [(0xFFFFFFFFFFFFF >> i) ^ (0xABCDE1234567 * i) for i in range(4)]
                memq = [(0xFEDCBA9876543 >> i) ^ (0x1111111111111 * i) for i in range(4)]
                m = machine(mod, zmm={25: packq(destq), 19: packq(srcq)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packq(memq))})
                m.step(dec(mod, [0x62, 0x22, 0xE5, 0xA3, 0xB5, 0x4C, 0x81, 0x01]))
                comp = madd_model(destq, srcq, memq)
                self.assertEqual(m.zmm[25], packq([comp[0], 0, comp[2], 0]))
                # vgf2p8mulb xmm17{k2=0x8001}, xmm3, [rax+16] merging per byte, upper zeroed
                destb = [(i * 37 + 11) % 256 for i in range(16)]; srcb = [(i * 53 + 3) % 256 for i in range(16)]
                memb = [(i * 91 + 7) % 256 for i in range(16)]
                m = machine(mod, zmm={17: packb(destb) | (0xFF << 200), 3: packb(srcb)}, k={2: 0x8001}, mem={16: (16, packb(memb))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0xCF, 0x48, 0x01]))
                want = [gf_mul(srcb[i], memb[i]) if i in (0, 15) else destb[i] for i in range(16)]
                self.assertEqual(m.zmm[17], packb(want))
                # vgf2p8mulb xmm31{k7=0x0F0F}{z}, xmm0, [rax] zeroing per byte
                m = machine(mod, zmm={31: packb(destb), 0: packb(srcb)}, k={7: 0x0F0F}, mem={0: (16, packb(memb))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x8F, 0xCF, 0x38]))
                want = [gf_mul(srcb[i], memb[i]) if (0x0F0F >> i) & 1 else 0 for i in range(16)]
                self.assertEqual(m.zmm[31], packb(want))
                # vpmadd52huq zmm17{k2=0x81}, zmm3, [rax+64] merging per qword
                destq = [0x123456789ABCDEF * i + 7 for i in range(8)]
                srcq = [(0xFFFFFFFFFFFFF >> (i % 5)) ^ (0xABCDE1234567 * i) for i in range(8)]
                memq = [(0xFEDCBA9876543 >> (i % 7)) ^ (0x1111111111111 * i) for i in range(8)]
                m = machine(mod, zmm={17: packq(destq), 3: packq(srcq)}, k={2: 0x81}, mem={64: (64, packq(memq))})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x4A, 0xB5, 0x48, 0x01]))
                comp = madd_model(destq, srcq, memq)
                self.assertEqual(m.zmm[17], packq([comp[i] if i in (0, 7) else destq[i] for i in range(8)]))
if __name__ == "__main__":
    unittest.main()
