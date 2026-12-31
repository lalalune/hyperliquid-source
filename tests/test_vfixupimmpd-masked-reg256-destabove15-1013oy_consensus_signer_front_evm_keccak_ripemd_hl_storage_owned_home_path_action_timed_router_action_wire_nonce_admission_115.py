import math, struct, sys, unittest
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

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]

def token(a_bits):
    exp = (a_bits >> 52) & 0x7FF
    frac = a_bits & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return 0 if a_bits >> 51 & 1 else 1
    if exp == 0 and frac == 0: return 2
    if a_bits == dbits(1.0): return 3
    if exp == 0x7FF: return 4 if a_bits >> 63 else 5
    return 6 if a_bits >> 63 else 7

RESP = [None, None, None, 0xFFF8000000000000, dbits(float("-inf")), dbits(float("inf")),
        None, dbits(-0.0), dbits(0.0), dbits(-1.0), dbits(1.0), dbits(0.5),
        dbits(90.0), dbits(math.pi / 2), 0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF]
def fixup(a_bits, tbl_bits, old_bits):
    resp = (tbl_bits >> (4 * token(a_bits))) & 15
    if resp == 0: return old_bits
    if resp == 1: return a_bits
    if resp == 2: return (a_bits & (1 << 63)) | 0x7FF8000000000000 | (a_bits & ((1 << 51) - 1))
    if resp == 6: return (a_bits & (1 << 63)) | dbits(float("inf"))
    return RESP[resp]

def table(resps):
    out = 0
    for j, r in enumerate(resps): out |= r << (4 * j)
    return out

SRC1 = [0x7FF8000000000001, dbits(-0.0), dbits(float("inf")), dbits(2.5)]
TBL = [table([10, 2, 5, 9, 8, 7, 1, 13]), table([3, 3, 4, 4, 4, 4, 4, 4]),
       table([0, 0, 0, 0, 0, 5, 0, 0]), table([14, 15, 12, 11, 6, 6, 9, 0])]
OLD = [0xA0A0A0A0A0A0A0A0, 0xB1B1B1B1B1B1B1B1, 0xC2C2C2C2C2C2C2C2, 0xD3D3D3D3D3D3D3D3]
def model(s1, tbl, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(fixup(s1[i], tbl[i], old[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return packq(out)

BASE = [0x62, 0xE3, 0xE5, 0x2A, 0x54, 0xCC, 0x05]
class MaskedReg256DestAbove15Vfixupimmpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ (BASE, 17, ("x", 4), 3 | 2 << 5 | 5 << 9, 7), ([0x62, 0x23, 0xE5, 0xA7, 0x54, 0xFC, 0xFF], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 0xFF << 9, 7), ([0x62, 0xE3, 0xFD, 0x29, 0x54, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5, 7), ([0x62, 0xE3, 0xE5, 0xAA, 0x54, 0xCC, 0x05], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 5 << 9, 7), ([0x62, 0x83, 0x9D, 0x22, 0x54, 0xCF, 0xA5], 17, ("x", 31), 28 | 2 << 5 | 0xA5 << 9, 7), ([0x62, 0x23, 0x85, 0x2B, 0x54, 0xC0, 0x3C], 24, ("x", 16), 15 | 3 << 5 | 0x3C << 9, 7), ([0x62, 0x43, 0xBD, 0xAD, 0x54, 0xC9, 0x81], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 0x81 << 9, 7), ([0x62, 0xA3, 0x85, 0x26, 0x54, 0xE1, 0x00], 20, ("x", 17), 31 | 6 << 5, 7), ([0x62, 0xA3, 0xFD, 0x22, 0x54, 0xCA, 0x5A], 17, ("x", 18), 16 | 2 << 5 | 0x5A << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vfixupimmpd", ("x", a), b, 32, cc, size))
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x53), (4, 0x55), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(BASE); b[idx] = val; bad.append(b)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x3, 0xC, 0x6, 0xFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(SRC1), 4: packq(TBL)})
                    m.step(dec(mod, BASE))
                    self.assertEqual(m.zmm[17], model(SRC1, TBL, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, TBL, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(SRC1), 4: packq(TBL)})
                    m.step(dec(mod, [0x62, 0xE3, 0xE5, 0xAA, 0x54, 0xCC, 0x05]))
                    self.assertEqual(m.zmm[17], model(SRC1, TBL, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(SRC1), 4: packq(TBL)})
                m.step(dec(mod, BASE))
                self.assertEqual(m.zmm[17], packq([dbits(1.0), dbits(float("-inf")), dbits(float("inf")), OLD[3]]))
                toks = [0x7FF8000000000001, 0x7FF4000000000002, dbits(0.0), dbits(1.0),
                        dbits(float("-inf")), dbits(float("inf")), dbits(-2.5), dbits(2.5)]
                for resp in range(16):
                    tbl = [table([resp] * 8)] * 4
                    for half in (toks[:4], toks[4:]):
                        m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(half), 4: packq(tbl)})
                        m.step(dec(mod, BASE))
                        self.assertEqual(m.zmm[17], model(half, tbl, OLD, 0xF, 0), (resp, half))
                s1 = [0xFFF4000000000002, dbits(-1.0), 0x8000000000000001, 1]
                tbl = [table([2, 2, 2, 2, 2, 2, 1, 1]) | (0xFFFFFFFF << 32)] * 4
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(s1), 4: packq(tbl)})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x54, 0xCC, 0xFF]))
                self.assertEqual(m.zmm[17], packq([0xFFFC000000000002, 0xBFF0000000000000, 0x8000000000000001, 1]))
                m = machine(mod, k={2: 0xA}, ymm={17: packq(SRC1), 4: packq(TBL)})
                m.step(dec(mod, [0x62, 0xE3, 0xF5, 0x22, 0x54, 0xCC, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC1, TBL, SRC1, 0xA, 0))
                m = machine(mod, k={2: 0x5}, ymm={17: packq(TBL), 3: packq(SRC1)})
                m.step(dec(mod, [0x62, 0xA3, 0xE5, 0x2A, 0x54, 0xC9, 0x05]))
                self.assertEqual(m.zmm[17], model(SRC1, TBL, TBL, 0x5, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(OLD), 8: packq(SRC1), 9: packq(TBL)})
                m.step(dec(mod, [0x62, 0x43, 0xBD, 0xAD, 0x54, 0xC9, 0x81]))
                self.assertEqual(m.zmm[25], model(SRC1, TBL, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
