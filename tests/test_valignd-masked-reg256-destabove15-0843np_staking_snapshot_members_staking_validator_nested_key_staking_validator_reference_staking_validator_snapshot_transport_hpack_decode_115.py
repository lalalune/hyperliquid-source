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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC1 = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888]
SRC2 = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3, 0xE4E4E4E4, 0xF5F5F5F5, 0x06060606, 0x17171717]
OLD = [0x90000000 + i for i in range(8)]
def model(src1, src2, old, mask, z, imm):
    concat = list(src2) + list(src1)
    shift = imm & 7
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append(concat[shift + i])
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Valignd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x65, 0x2A, 0x03, 0xCC, 0x03], 17, ("x", 4), 3 | 2 << 5 | 3 << 9, 7), ([0x62, 0x23, 0x65, 0xA7, 0x03, 0xFC, 0x09], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 9 << 9, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x03, 0xC0, 0x08], 16, ("x", 0), 0 | 1 << 5 | 8 << 9, 7), ([0x62, 0xE3, 0x65, 0xAA, 0x03, 0xCC, 0x03], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 3 << 9, 7), ([0x62, 0x83, 0x1D, 0x22, 0x03, 0xCF, 0x05], 17, ("x", 31), 28 | 2 << 5 | 5 << 9, 7), ([0x62, 0x23, 0x05, 0x2B, 0x03, 0xC0, 0x07], 24, ("x", 16), 15 | 3 << 5 | 7 << 9, 7), ([0x62, 0x43, 0x3D, 0xAD, 0x03, 0xC9, 0x02], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 2 << 9, 7), ([0x62, 0xA3, 0x05, 0x26, 0x03, 0xE1, 0xFF], 20, ("x", 17), 31 | 6 << 5 | 0xFF << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("valignd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x65, 0x2A, 0x03, 0xCC, 0x03]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x02), (4, 0x04), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 2, 3, 5, 7, 8, 9, 0xFF, 0xF8]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(SRC2)})
                        m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x03, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0, imm) & ((1 << 128) - 1), (imm, hex(mask)))
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(SRC2)})
                        m.step(dec(mod, [0x62, 0xE3, 0x65, 0xAA, 0x03, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1, imm), (imm, hex(mask)))
                # imm 0 is src2, imm 1 slides src1 dword0 into top, imm 8 wraps to 0
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x03, 0xCC, 0x00]))
                self.assertEqual(m.zmm[17], packd(SRC2))
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x03, 0xCC, 0x01]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, SRC2[1])
                self.assertEqual((m.zmm[17] >> 224) & 0xFFFFFFFF, SRC1[0])
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x2A, 0x03, 0xCC, 0x08]))
                self.assertEqual(m.zmm[17], packd(SRC2))
                # destination aliasing src1: src1 is old dest, read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0x75, 0x22, 0x03, 0xCC, 0x03]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0, 3))
                # destination aliasing src2
                m = machine(mod, k={2: 0x55}, ymm={17: packd(SRC2), 3: packd(SRC1)})
                m.step(dec(mod, [0x62, 0xA3, 0x65, 0x2A, 0x03, 0xC9, 0x03]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x55, 0, 3))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 8: packd(SRC1), 9: packd(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0x3D, 0xAD, 0x03, 0xC9, 0x02]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x81, 1, 2))
if __name__ == "__main__": unittest.main()
