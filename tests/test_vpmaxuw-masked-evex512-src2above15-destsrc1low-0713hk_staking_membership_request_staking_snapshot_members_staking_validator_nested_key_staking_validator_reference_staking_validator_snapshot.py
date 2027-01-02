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
A = [0, 65535, 32768, 32767, 1000, 60000, 12345, 54321, 3000, 10919, 18838, 26757, 34676, 42595, 50514, 58433, 816, 8735, 16654, 24573, 32492, 40411, 48330, 56249, 64168, 6551, 14470, 22389, 30308, 38227, 46146, 54065]
A2 = [65535, 0, 32767, 32768, 60000, 1000, 54321, 12345, 50000, 23657, 62850, 36507, 10164, 49357, 23014, 62207, 35864, 9521, 48714, 22371, 61564, 35221, 8878, 48071, 21728, 60921, 34578, 8235, 47428, 21085, 60278, 33935]
B = [500, 65534, 32769, 1, 2000, 59000, 12344, 54322, 20000, 39367, 58734, 12565, 31932, 51299, 5130, 24497, 43864, 63231, 17062, 36429, 55796, 9627, 28994, 48361, 2192, 21559, 40926, 60293, 14124, 33491, 52858, 6689]
OLD = [40000, 40001, 40002, 40003, 40004, 40005, 40006, 40007, 40008, 40009, 40010, 40011, 40012, 40013, 40014, 40015, 40016, 40017, 40018, 40019, 40020, 40021, 40022, 40023, 40024, 40025, 40026, 40027, 40028, 40029, 40030, 40031]
def model(a, b, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append(max(a[i], b[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,62,209],2,("x",17),50),([98,178,101,202,62,209],2,("x",17),58),([98,18,125,207,62,255],15,("x",31),15),([98,178,5,73,62,192],0,("x",16),241),([98,50,85,75,62,204],9,("x",20),83),([98,18,13,205,62,197],8,("x",29),237),([98,178,117,78,62,251],7,("x",19),22),([98,178,45,76,62,221],3,("x",21),164),([98,50,77,74,62,230],12,("x",22),98),([98,178,109,73,62,201],1,("x",17),33),([98,146,61,73,62,232],5,("x",24),129),([98,50,69,79,62,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxuw", ("x", a), b, 64, cc, 6))
                base = [98,178,101,74,62,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,182),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,26),(3,106),(3,90),(3,66),(4,61),(4,63),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0xF0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,74,62,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,202,62,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,125,207,62,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,5,73,62,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,85,75,62,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,13,205,62,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,178,101,74,62,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,62,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [500, 65535, 32769, 32767, 2000, 60000, 12345, 54322, 20000, 39367, 58734, 26757, 34676, 51299, 50514, 58433, 43864, 63231, 17062, 36429, 55796, 40411, 48330, 56249, 64168, 21559, 40926, 60293, 30308, 38227, 52858, 54065])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,62,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65535, 65534, 32769, 32768, 60000, 59000, 54321, 54322, 50000, 39367, 62850, 36507, 31932, 51299, 23014, 62207, 43864, 63231, 48714, 36429, 61564, 35221, 28994, 48361, 21728, 60921, 40926, 60293, 47428, 33491, 60278, 33935])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,62,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,202,62,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,62,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 54065)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
