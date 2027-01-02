import sys, unittest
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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack_w(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def unpack_w(value):
    return [(value >> (16 * i)) & 0xFFFF for i in range(32)]
SRC1 = [0x1000 + i for i in range(32)]
SRC2 = [0x2000 + i for i in range(32)]
SRC2B = [0x3000 + i for i in range(32)]
IDX = [0, 32, 63, 31, 0xFFC5, 64, 127, 0xFFFF, 1, 33, 62, 30, 17, 48, 15, 16, 2, 34, 61, 29, 18, 49, 14, 47, 3, 35, 60, 28, 19, 50, 13, 46]
def model(src2, src1, old, mask, z):
    table = list(src1) + list(src2)
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(table[old[lane] & 63])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_w(out)
ALL = 0xFFFFFFFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,221,66,117,204],17,4,322),([98,226,221,194,117,204],17,4,330),([98,226,253,65,117,192],16,0,257),([98,66,133,199,117,255],31,15,511),([98,66,149,69,117,193],24,9,469),([98,226,245,67,117,226],20,2,275),([98,194,181,196,117,211],18,11,412),([98,226,237,70,117,255],23,7,294),([98,66,205,193,117,230],28,14,361),([98,194,141,71,117,216],19,8,487),([98,98,213,194,117,211],26,3,346),([98,66,165,69,117,244],30,12,437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2w", ("x", a), ("x", b), 2, cc, 6))
                base = [98,226,221,66,117,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(1,230),(2,93),(2,217),(2,220),(2,222),(2,223),(3,64),(3,82),(3,74),(3,2),(3,34),(3,98),(4,116),(4,118),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_w(IDX), 20: pack_w(SRC1), 4: pack_w(SRC2)})
                    m.step(dec(mod, [98,226,221,66,117,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_w(IDX), 20: pack_w(SRC1), 4: pack_w(SRC2)})
                    m.step(dec(mod, [98,226,221,194,117,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_w(IDX), 15: pack_w(SRC2B)})
                m.step(dec(mod, [98,66,133,199,117,255])); self.assertEqual(m.zmm[31], model(SRC2B, IDX, IDX, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack_w(IDX), 0: pack_w(SRC2)})
                m.step(dec(mod, [98,226,253,65,117,192])); self.assertEqual(m.zmm[16], model(SRC2, IDX, IDX, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={24: pack_w(IDX), 29: pack_w(SRC1), 9: pack_w(SRC2B)})
                m.step(dec(mod, [98,66,149,69,117,193])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, IDX, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack_w(IDX), 4: pack_w(SRC2)})
                m.step(dec(mod, [98,226,237,66,117,212])); self.assertEqual(m.zmm[18], model(SRC2, IDX, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={18: pack_w(IDX), 4: pack_w(SRC2)})
                m.step(dec(mod, [98,226,237,66,117,212])); self.assertEqual(m.zmm[18], model(SRC2, IDX, IDX, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack_w(IDX), 20: pack_w(SRC1), 4: pack_w(SRC2)})
            m.step(dec(mod, [98,226,221,66,117,204]))
            self.assertEqual(unpack_w(m.zmm[17]), [4096, 8192, 8223, 4127, 4101, 4096, 8223, 8223, 4097, 8193, 8222, 4126, 4113, 8208, 4111, 4112, 4098, 8194, 8221, 4125, 4114, 8209, 4110, 8207, 4099, 8195, 8220, 4124, 4115, 8210, 4109, 8206])
            m = machine(mod, k={2: 0}, zmm={17: pack_w(IDX), 20: pack_w(SRC1), 4: pack_w(SRC2)})
            m.step(dec(mod, [98,226,221,66,117,204])); self.assertEqual(m.zmm[17], pack_w(IDX))
            m = machine(mod, k={2: 0}, zmm={17: pack_w(IDX), 20: pack_w(SRC1), 4: pack_w(SRC2)})
            m.step(dec(mod, [98,226,221,194,117,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={17: pack_w(IDX), 20: pack_w(SRC1), 4: pack_w(SRC2)})
            m.step(dec(mod, [98,226,221,66,117,204]))
            self.assertEqual(unpack_w(m.zmm[17]), IDX[:31] + [0x200E])
if __name__ == "__main__": unittest.main()
