import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_signer_front_115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import action_timed_router_115  # noqa: E402
import action_wire_nonce_admission_115  # noqa: E402
MODULES = [consensus_signer_front_115, evm_keccak_ripemd_115, hl_storage_owned_home_path_115, action_timed_router_115, action_wire_nonce_admission_115]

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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

S = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888]
OLD = [0xA0000000 + i for i in range(8)]
def model(s, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            sel = (imm >> (2 * (lane % 4))) & 3
            out.append(s[(lane // 4) * 4 + sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packd(out)

class MaskedReg256DestAbove15VpermilpsImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x7D, 0x2A, 0x04, 0xCD, 0x1B], 17, ("x", 5), 434, 7), ([0x62, 0xE3, 0x7D, 0xAA, 0x04, 0xCD, 0x1B], 17, ("x", 5), 442, 7), ([0x62, 0x23, 0x7D, 0xAF, 0x04, 0xFC, 0xFF], 31, ("x", 20), 4095, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x04, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x83, 0x7D, 0x2A, 0x04, 0xCF, 0x5A], 17, ("x", 31), 1442, 7), ([0x62, 0x23, 0x7D, 0x2B, 0x04, 0xC0, 0x01], 24, ("x", 16), 19, 7), ([0x62, 0x43, 0x7D, 0xAD, 0x04, 0xC9, 0x07], 25, ("x", 9), 125, 7), ([0x62, 0xA3, 0x7D, 0x2E, 0x04, 0xE1, 0x63], 20, ("x", 17), 1590, 7), ([0x62, 0xA3, 0x7D, 0x2A, 0x04, 0xC9, 0x03], 17, ("x", 17), 50, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermilps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x7D, 0x2A, 0x04, 0xCD, 0x1B]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x79), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (3, 0x22), (4, 0x0C), (4, 0x00), (4, 0xFF), (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0x1FF]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 5: packd(S)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x04, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(S, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(S, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 5: packd(S)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0xAA, 0x04, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(S, OLD, mask, 1, 0x1B), hex(mask))
                for imm in [0, 0x1B, 0xE4, 0x63, 0xFF]:
                    m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 5: packd(S)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x04, 0xCD, imm]))
                    self.assertEqual(m.zmm[17], model(S, OLD, 0xFF, 0, imm), imm)
                m = machine(mod, k={2: 0xA5}, ymm={17: packd(S)})
                m.step(dec(mod, [0x62, 0xA3, 0x7D, 0x2A, 0x04, 0xC9, 0x03]))
                self.assertEqual(m.zmm[17], model(S, S, 0xA5, 0, 3))
                m = machine(mod, k={5: 0xC3}, ymm={25: packd(OLD), 9: packd(S)})
                m.step(dec(mod, [0x62, 0x43, 0x7D, 0xAD, 0x04, 0xC9, 0x07]))
                self.assertEqual(m.zmm[25], model(S, OLD, 0xC3, 1, 7))
if __name__ == "__main__": unittest.main()
