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
def busd_model(old, src, mem, sat=False):
    out = []
    for i, o in enumerate(old):
        total = o + sum(src[4 * i + j] * mem[4 * i + j] for j in range(4))
        if sat: total = max(-(1 << 31), min((1 << 31) - 1, total))
        out.append(total & 0xFFFFFFFF)
    return out
def wssd_model(old, src, mem):
    return [(o + sum(src[2 * i + j] * mem[2 * i + j] for j in range(2))) & 0xFFFFFFFF
            for i, o in enumerate(old)]

class MaskedMemDestAbove15VpdpbusdVpdpbusdsVpdpwssd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x4A, 0x50, 0x48, 0x01], "vpdpbusd", 17, ("m", 0, None, 1, 64, False), 64, 802, 7),
                    ([0x62, 0x22, 0x65, 0xA3, 0x51, 0x4C, 0x81, 0x01], "vpdpbusds", 25, ("m", 1, 8, 4, 32, False), 32, 4955, 8),
                    ([0x62, 0xE2, 0x65, 0x0A, 0x52, 0x48, 0x01], "vpdpwssd", 17, ("m", 0, None, 1, 16, False), 16, 898, 7),
                    ([0x62, 0x62, 0x7D, 0x8F, 0x50, 0x38], "vpdpbusd", 31, ("m", 0, None, 1, 0, False), 16, 15, 6),
                    ([0x62, 0xE2, 0x65, 0x4A, 0x51, 0x48, 0x01], "vpdpbusds", 17, ("m", 0, None, 1, 64, False), 64, 866, 7),
                    ([0x62, 0xE2, 0x65, 0x4A, 0x52, 0x48, 0x01], "vpdpwssd", 17, ("m", 0, None, 1, 64, False), 64, 930, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x65, 0x4A, 0x50, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0x64), (2, 0x66), (2, 0x61), (2, 0xE5),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A), (4, 0x53),
                                 (4, 0x4F), (4, 0xCF), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpdpbusd zmm17{k2}, zmm3, [rax+64] merging, per-dword mask
                dest = [1000 * i - 5000 for i in range(16)]
                srcb = [(i * 37) % 256 for i in range(64)]
                memb = [((i * 53) % 256) - 128 for i in range(64)]
                k = 0xA5A5
                m = machine(mod, zmm={17: packd(dest), 3: packb(srcb)}, k={2: k}, mem={64: (64, packb(memb))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x4A, 0x50, 0x48, 0x01]))
                comp = busd_model(dest, srcb, memb)
                want = [comp[i] if (k >> i) & 1 else dest[i] & 0xFFFFFFFF for i in range(16)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vpdpbusds ymm25{k3=5}{z}, ymm19, [rcx+r8*4+32] zeroing, saturation both ends
                dest = [(1 << 31) - 11, 7, -(1 << 31) + 10, 9, 1, 2, 3, 4]
                srcb = [255] * 32; memb = [127] * 4 + [0] * 4 + [-128] * 4 + [0] * 20
                m = machine(mod, zmm={25: packd(dest), 19: packb(srcb)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packb(memb))})
                m.step(dec(mod, [0x62, 0x22, 0x65, 0xA3, 0x51, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packd([(1 << 31) - 1, 0, -(1 << 31), 0, 0, 0, 0, 0]))
                # vpdpwssd xmm17{k2=1}, xmm3, [rax+16] merging, upper zeroed
                dest = [100, 200, 300, 400]; srcw = [1000, -2000, 3000, -4000, 5, 6, 7, 8]
                memw = [-3000, 4000, 10, 20, 30, 40, 50, 60]
                m = machine(mod, zmm={17: packd(dest) | (0xFF << 200), 3: packw(srcw)}, k={2: 1}, mem={16: (16, packw(memw))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x52, 0x48, 0x01]))
                comp = wssd_model(dest, srcw, memw)
                self.assertEqual(m.zmm[17], packd([comp[0], 200, 300, 400]))
                # vpdpbusd xmm31{k7=3}{z}, xmm0, [rax] zeroing
                dest = [10, -20, 30, 40]; srcb = list(range(16)); memb = [(-1) ** i * (i + 1) for i in range(16)]
                m = machine(mod, zmm={31: packd(dest), 0: packb(srcb)}, k={7: 3}, mem={0: (16, packb(memb))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x8F, 0x50, 0x38]))
                comp = busd_model(dest, srcb, memb)
                self.assertEqual(m.zmm[31], packd([comp[0], comp[1], 0, 0]))
                # vpdpwssd zmm17{k2=0x8001}, zmm3, [rax+64] merging, per-dword mask
                dest = list(range(16)); srcw = [i * 2000 - 30000 for i in range(32)]
                memw = [20000 - i * 1200 for i in range(32)]
                m = machine(mod, zmm={17: packd(dest), 3: packw(srcw)}, k={2: 0x8001}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x4A, 0x52, 0x48, 0x01]))
                comp = wssd_model(dest, srcw, memw)
                self.assertEqual(m.zmm[17], packd([comp[i] if i in (0, 15) else dest[i] for i in range(16)]))
if __name__ == "__main__":
    unittest.main()
