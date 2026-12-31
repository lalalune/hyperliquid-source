import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

SRC = [0x1000 + i for i in range(16)]
OLD = [0xA000 + i for i in range(16)]
def model(src, old, mask, z, imm8):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            chunk, within = lane // 8, lane % 8
            sel = within if within < 4 else 4 + (imm8 >> (2 * (within - 4)) & 3)
            out.append(src[chunk * 8 + sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)

class MaskedReg256DestAbove15Vpshufhw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x7E, 0x2A, 0x70, 0xCD, 0x1B], 17, ("x", 5), 434, 7), ([0x62, 0xE1, 0x7E, 0xAA, 0x70, 0xCD, 0x1B], 17, ("x", 5), 442, 7), ([0x62, 0x01, 0x7E, 0x2F, 0x70, 0xFE, 0xE4], 31, ("x", 30), 3655, 7), ([0x62, 0xE1, 0x7E, 0x29, 0x70, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x81, 0x7E, 0x2A, 0x70, 0xCF, 0xFF], 17, ("x", 31), 4082, 7), ([0x62, 0x21, 0x7E, 0x2B, 0x70, 0xC0, 0x1B], 24, ("x", 16), 435, 7), ([0x62, 0x41, 0x7E, 0xAD, 0x70, 0xC9, 0xE4], 25, ("x", 9), 3661, 7), ([0x62, 0xA1, 0x7E, 0x2E, 0x70, 0xE1, 0x4E], 20, ("x", 17), 1254, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshufhw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0x7E, 0x2A, 0x70, 0xCD, 0x1B]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE5), (2, 0xFE), (2, 0x7D), (2, 0x7F), (2, 0x76), (2, 0x06), (3, 0x28), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (4, 0x71), (4, 0x72), (4, 0x6F), (5, 0x8D), (5, 0x4D), (5, 0x0D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x0F0F, 0xF0F0, 0x1234, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7E, 0x2A, 0x70, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7E, 0xAA, 0x70, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, 0x1B), hex(mask))
                for imm8, raw in [(0x00, [0x62, 0xE1, 0x7E, 0x29, 0x70, 0xC0, 0x00]), (0xFF, [0x62, 0x81, 0x7E, 0x2A, 0x70, 0xCF, 0xFF]), (0xE4, [0x62, 0x41, 0x7E, 0xAD, 0x70, 0xC9, 0xE4])]:
                    dest = {0x00: 16, 0xFF: 17, 0xE4: 25}[imm8]
                    srcidx = {0x00: 0, 0xFF: 31, 0xE4: 9}[imm8]
                    kk = {0x00: 1, 0xFF: 2, 0xE4: 5}[imm8]
                    zz = 1 if imm8 == 0xE4 else 0
                    m = machine(mod, k={kk: 0xBEEF}, ymm={dest: packw(OLD), srcidx: packw(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[dest], model(SRC, OLD, 0xBEEF, zz, imm8), hex(imm8))
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packw(SRC)})
                m.step(dec(mod, [0x62, 0xA1, 0x7E, 0x2A, 0x70, 0xC9, 0x4E]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAAAA, 0, 0x4E))
if __name__ == "__main__": unittest.main()
