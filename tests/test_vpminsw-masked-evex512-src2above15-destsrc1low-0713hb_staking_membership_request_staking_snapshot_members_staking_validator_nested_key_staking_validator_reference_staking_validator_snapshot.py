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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [0, 1, 32767, 32768, 65535, 40000, 30000, 12345, 54321, 22222, 32766, 32769, 65534, 2, 50000, 10000, 0, 65535, 32768, 32767, 11111, 44444, 33333, 60000, 25000, 35000, 45000, 55000, 15000, 5000, 62000, 8000]
A2 = [65535, 0, 32768, 32767, 50000, 10000, 60000, 20000, 1, 65534, 32769, 32766, 40001, 29999, 1234, 54321, 32768, 0, 65535, 1, 22222, 55555, 11111, 44444, 30000, 30001, 29999, 32767, 32768, 40000, 20000, 60000]
B = [1, 0, 32768, 32767, 0, 30000, 40000, 12346, 54320, 22223, 32767, 32768, 65535, 1, 49999, 10001, 65535, 0, 32767, 32768, 11112, 44443, 33334, 59999, 25001, 34999, 45001, 54999, 15001, 4999, 61999, 8001]
OLD = [42240, 42241, 42242, 42243, 42244, 42245, 42246, 42247, 42248, 42249, 42250, 42251, 42252, 42253, 42254, 42255, 42256, 42257, 42258, 42259, 42260, 42261, 42262, 42263, 42264, 42265, 42266, 42267, 42268, 42269, 42270, 42271]
def smin(x, y):
    sx = x - 0x10000 if x & 0x8000 else x
    sy = y - 0x10000 if y & 0x8000 else y
    return (sx if sx < sy else sy) & 0xFFFF
def model(a, b, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append(smin(a[i], b[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,101,74,234,209],2,("x",17),50),([98,177,101,202,234,209],2,("x",17),58),([98,17,125,207,234,255],15,("x",31),15),([98,177,5,73,234,192],0,("x",16),241),([98,49,85,75,234,204],9,("x",20),83),([98,17,13,205,234,197],8,("x",29),237),([98,177,117,78,234,251],7,("x",19),22),([98,177,45,76,234,221],3,("x",21),164),([98,49,77,74,234,230],12,("x",22),98),([98,177,109,73,234,201],1,("x",17),33),([98,145,61,73,234,232],5,("x",24),129),([98,49,69,79,234,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpminsw", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,234,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,26),(3,106),(3,90),(3,66),(4,233),(4,235),(4,239),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0xF0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,74,234,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,202,234,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,125,207,234,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,5,73,234,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,85,75,234,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,13,205,234,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,101,74,234,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,234,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [0, 0, 32768, 32768, 65535, 40000, 40000, 12345, 54320, 22222, 32766, 32768, 65534, 1, 49999, 10000, 65535, 65535, 32768, 32768, 11111, 44443, 33333, 59999, 25000, 34999, 45000, 54999, 15000, 4999, 61999, 8000])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,234,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65535, 0, 32768, 32767, 50000, 10000, 40000, 12346, 54320, 65534, 32769, 32768, 40001, 1, 49999, 54321, 32768, 0, 65535, 32768, 11112, 44443, 33334, 44444, 25001, 34999, 45001, 54999, 32768, 40000, 61999, 60000])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,234,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,202,234,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,234,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 8000)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
