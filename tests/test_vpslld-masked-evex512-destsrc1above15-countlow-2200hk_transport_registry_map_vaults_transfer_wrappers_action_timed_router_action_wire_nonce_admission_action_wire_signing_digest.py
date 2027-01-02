import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_registry_map_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402
import action_timed_router_115  # noqa: E402
import action_wire_nonce_admission_115  # noqa: E402
import action_wire_signing_digest_115  # noqa: E402
MODULES = [transport_registry_map_115, vaults_transfer_wrappers_115, action_timed_router_115, action_wire_nonce_admission_115, action_wire_signing_digest_115]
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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [(i * 0x01010101 + 0x1234567) & 0xFFFFFFFF for i in range(16)]
A2 = [(0x80000000 >> (i % 8)) | (i * 7 + 1) for i in range(16)]
OLD = [0xA0A0A000 + i for i in range(16)]
def model(a, old, mask, z, count):
    return pack32([((0 if count >= 32 else (a[i] << count) & 0xFFFFFFFF) if mask >> i & 1 else (0 if z else old[i])) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15CountLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,242,228],20,('x',4),339),([98,225,85,195,242,228],20,('x',4),347),([98,225,125,65,242,192],16,('x',0),257),([98,65,5,199,242,255],31,('x',15),511),([98,65,21,69,242,201],25,('x',9),469),([98,193,117,194,242,214],18,('x',14),282),([98,97,29,68,242,218],27,('x',2),452),([98,65,125,65,242,240],30,('x',8),257)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpslld", ("x", a), b, 64, cc, 6))
                base = [98,225,85,67,242,228]
                bad = []
                for idx, val in [(1,224),(1,226),(1,227),(1,241),(1,161),(1,233),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,75),(4,241),(4,243),(4,56),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for count in [0,1,7,15,31,32,33,63,64,(1<<64)-1]:
                    for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 1, 1<<15]:
                        m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: count})
                        m.step(dec(mod, [98,225,85,67,242,228]))
                        self.assertEqual(m.zmm[20], model(A, OLD, mask, 0, count), (count, hex(mask)))
                        self.assertEqual(m.xmm[20], model(A, OLD, mask, 0, count) & ((1 << 128) - 1))
                        m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: count | (0xFF << 64)})
                        m.step(dec(mod, [98,225,85,195,242,228]))
                        self.assertEqual(m.zmm[20], model(A, OLD, mask, 1, count), (count, hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(A2), 15: 3})
                m.step(dec(mod, [98,65,5,199,242,255])); self.assertEqual(m.zmm[31], model(A2, A2, ALL, 1, 3))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack32(A), 8: 5})
                m.step(dec(mod, [98,65,125,65,242,240])); self.assertEqual(m.zmm[30], model(A, OLD, 0x5555, 0, 5))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack32(A2), 9: 31})
                m.step(dec(mod, [98,65,21,69,242,201])); self.assertEqual(m.zmm[25], model(A2, OLD, 0xAAAA, 0, 31))
                m = machine(mod, k={3: 0xAAAA}, zmm={20: pack32(A), 4: 2})
                m.step(dec(mod, [98,225,93,67,242,228])); self.assertEqual(m.zmm[20], model(A, A, 0xAAAA, 0, 2))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack32(A), 4: 0})
            m.step(dec(mod, [98,225,85,67,242,228])); self.assertEqual(m.zmm[20], pack32(A))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: 4})
            m.step(dec(mod, [98,225,85,67,242,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: 4})
            m.step(dec(mod, [98,225,85,195,242,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack32(A), 4: 32})
            m.step(dec(mod, [98,225,85,67,242,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack32(A), 4: 1})
            m.step(dec(mod, [98,225,85,67,242,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, (A[15] << 1) & 0xFFFFFFFF)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
