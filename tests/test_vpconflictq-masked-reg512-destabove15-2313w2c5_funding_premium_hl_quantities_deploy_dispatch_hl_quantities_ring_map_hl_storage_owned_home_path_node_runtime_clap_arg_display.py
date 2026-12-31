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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [1234605616436508552, 153, 1234605616436508552, 153, 0, 0, 1234605616436508552, 153]
S2 = [5, 5, 7, 5, 7, 9, 9, 5]
OLD = [11529215046068469760, 12758997984315773201, 13988780922563076642, 15218563860810380083, 16448346799057683524, 17678129737304986965, 461168601842738790, 1690951540090042231]
def model(src, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            out.append(sum(1 << j for j in range(lane) if src[j] == src[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 253, 74, 196, 204], 17, ('x', 4), 2, 6), ([98, 226, 253, 202, 196, 204], 17, ('x', 4), 10, 6), ([98, 34, 253, 207, 196, 252], 31, ('x', 20), 15, 6), ([98, 226, 253, 73, 196, 192], 16, ('x', 0), 1, 6), ([98, 130, 253, 74, 196, 207], 17, ('x', 31), 2, 6), ([98, 34, 253, 75, 196, 192], 24, ('x', 16), 3, 6), ([98, 66, 253, 205, 196, 201], 25, ('x', 9), 13, 6), ([98, 162, 253, 78, 196, 225], 20, ('x', 17), 6, 6), ([98, 162, 253, 74, 196, 201], 17, ('x', 17), 2, 6), ([98, 2, 253, 76, 196, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpconflictq", ("x", a), b, 64, cc, size))
                base = [98, 226, 253, 74, 196, 204]
                bad = []
                for idx, val in [(1, 242), (1, 225), (1, 227), (1, 224), (1, 234), (1, 230), (2, 245), (2, 189), (2, 133), (2, 125), (2, 252), (2, 254), (2, 255), (2, 249), (3, 66), (3, 90), (3, 10), (3, 42), (3, 106), (3, 72), (4, 197), (4, 195), (4, 254), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 74, 196, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 202, 196, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 253, 74, 196, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 253, 205, 196, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 253, 207, 196, 252]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0, 1))
if __name__ == "__main__": unittest.main()
