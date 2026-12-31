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
BITS = 8; LANES = 64; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [0, 127, 128, 255, 60, 89, 118, 147, 176, 205, 234, 7, 36, 65, 94, 123, 152, 181, 210, 239, 12, 41, 70, 99, 128, 157, 186, 215, 244, 17, 46, 75, 104, 133, 162, 191, 220, 249, 22, 51, 80, 109, 138, 167, 196, 225, 254, 27, 56, 85, 114, 143, 172, 201, 230, 3, 32, 61, 90, 119, 148, 177, 206, 235]
S2 = [128, 255, 0, 127, 129, 254, 1, 64, 185, 238, 35, 88, 141, 194, 247, 44, 97, 150, 203, 0, 53, 106, 159, 212, 9, 62, 115, 168, 221, 18, 71, 124, 177, 230, 27, 80, 133, 186, 239, 36, 89, 142, 195, 248, 45, 98, 151, 204, 1, 54, 107, 160, 213, 10, 63, 116, 169, 222, 19, 72, 125, 178, 231, 28]
OLD = [192, 191, 190, 189, 188, 187, 186, 185, 184, 183, 182, 181, 180, 179, 178, 177, 176, 175, 174, 173, 172, 171, 170, 169, 168, 167, 166, 165, 164, 163, 162, 161, 160, 159, 158, 157, 156, 155, 154, 153, 152, 151, 150, 149, 148, 147, 146, 145, 144, 143, 142, 141, 140, 139, 138, 137, 136, 135, 134, 133, 132, 131, 130, 129]
def model(src, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            v = src[lane]; out.append(v if v < 128 else 256 - v)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 125, 74, 28, 204], 17, ('x', 4), 2, 6), ([98, 226, 125, 202, 28, 204], 17, ('x', 4), 10, 6), ([98, 34, 125, 207, 28, 252], 31, ('x', 20), 15, 6), ([98, 226, 125, 73, 28, 192], 16, ('x', 0), 1, 6), ([98, 130, 125, 74, 28, 207], 17, ('x', 31), 2, 6), ([98, 34, 125, 75, 28, 192], 24, ('x', 16), 3, 6), ([98, 66, 125, 205, 28, 201], 25, ('x', 9), 13, 6), ([98, 162, 125, 78, 28, 225], 20, ('x', 17), 6, 6), ([98, 162, 125, 74, 28, 201], 17, ('x', 17), 2, 6), ([98, 2, 125, 76, 28, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpabsb", ("x", a), b, 64, cc, size))
                base = [98, 226, 125, 74, 28, 204]
                bad = []
                for idx, val in [(1, 242), (1, 225), (1, 227), (1, 224), (1, 234), (1, 230), (2, 117), (2, 61), (2, 5), (2, 253), (2, 124), (2, 126), (2, 127), (2, 121), (3, 66), (3, 90), (3, 10), (3, 42), (3, 106), (3, 72), (4, 29), (4, 27), (4, 254), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 1148435428713435120, 36893488147419103231, 4722366482869645213695]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 74, 28, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 202, 28, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0b0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 125, 74, 28, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xb0b0b0b0b0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0c0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 125, 205, 28, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0c0c0c0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 125, 207, 28, 252]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0f0f0f0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
