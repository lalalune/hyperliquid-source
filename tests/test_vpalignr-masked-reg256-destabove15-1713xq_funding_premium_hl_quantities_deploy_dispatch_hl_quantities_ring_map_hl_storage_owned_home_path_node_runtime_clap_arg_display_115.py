import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
MODULES = [funding_premium115, hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, hl_storage_owned_home_path_115, node_runtime_clap_arg_display_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

S1 = list(range(0xA0, 0xC0))
S2 = list(range(0x40, 0x60))
OLD = [0x80 + i for i in range(32)]
def model(s1, s2, old, mask, z, imm):
    tmp = []
    for half in range(2):
        concat = s2[16 * half:16 * half + 16] + s1[16 * half:16 * half + 16]
        for i in range(16):
            j = i + imm
            tmp.append(concat[j] if j < 32 else 0)
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(tmp[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packb(out)

class MaskedReg256DestAbove15Vpalignr(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x55, 0x2A, 0x0F, 0xCC, 0x03], 17, ("x", 4), 82, 3, 7), ([0x62, 0xE3, 0x55, 0xAA, 0x0F, 0xCC, 0x03], 17, ("x", 4), 90, 3, 7), ([0x62, 0x03, 0x5D, 0xA7, 0x0F, 0xFC, 0x1F], 31, ("x", 28), 335, 31, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x0F, 0xC0, 0x00], 16, ("x", 0), 1, 0, 7), ([0x62, 0x83, 0x55, 0x2A, 0x0F, 0xCF, 0x23], 17, ("x", 31), 82, 35, 7), ([0x62, 0x23, 0x7D, 0x23, 0x0F, 0xC0, 0x10], 24, ("x", 16), 259, 16, 7), ([0x62, 0x43, 0x35, 0xAD, 0x0F, 0xC9, 0x20], 25, ("x", 9), 157, 32, 7), ([0x62, 0xA3, 0x75, 0x26, 0x0F, 0xE1, 0xFF], 20, ("x", 17), 278, 255, 7), ([0x62, 0xA3, 0x75, 0x22, 0x0F, 0xC9, 0x05], 17, ("x", 17), 274, 5, 7), ([0x62, 0xE3, 0xD5, 0x2A, 0x0F, 0xCC, 0x03], 17, ("x", 4), 82, 3, 7), ]
                for raw, a, b, cc, target, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.target, r.size),
                        ("vpalignr", ("x", a), b, 32, cc, target, size))
                base = [0x62, 0xE3, 0x55, 0x2A, 0x0F, 0xCC, 0x03]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1), (1, 0xE7), (2, 0x51), (2, 0x50), (2, 0x54), (2, 0x56), (3, 0x0A), (3, 0x6A), (3, 0x32), (3, 0x28), (4, 0x0E), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 3, 15, 16, 17, 31, 32, 35, 255]:
                    raw = [0x62, 0xE3, 0x55, 0x2A, 0x0F, 0xCC, imm]
                    rawz = [0x62, 0xE3, 0x55, 0xAA, 0x0F, 0xCC, imm]
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0FF00FF0, 0x1FFFFFFFF, 0xFFFFFFFFFFFFFFFF]:
                        m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, imm) & ((1 << 128) - 1), (imm, hex(mask)))
                        m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, imm), (imm, hex(mask)))
                m = machine(mod, k={2: 0xB0B0B0B0}, ymm={17: packb(S1)})
                m.step(dec(mod, [0x62, 0xA3, 0x75, 0x22, 0x0F, 0xC9, 0x05]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0B0B0, 0, 5))
                m = machine(mod, k={5: 0xC0C0C0C0}, ymm={25: packb(OLD), 9: packb(S2)})
                m.step(dec(mod, [0x62, 0x43, 0x35, 0xAD, 0x0F, 0xC9, 0x20]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0C0C0, 1, 32))
if __name__ == "__main__": unittest.main()
