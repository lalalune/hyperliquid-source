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
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def unpack_d(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
OLD = [0xA0000000 + i for i in range(16)]
SRC = [10, 20, 10, 30, 20, 10, 40, 30, 10, 50, 20, 60, 30, 10, 70, 20]
SRCB = [7] * 16
SRCC = list(range(100, 116))
def conflict(src, lane):
    out = 0
    for j in range(lane):
        if src[j] == src[lane]: out |= 1 << j
    return out
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(conflict(src, lane))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_d(out)
ALL = 0xFFFF
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,125,74,196,209], 2, ('x', 17), 2), ([98,178,125,202,196,209], 2, ('x', 17), 10), ([98,18,125,207,196,255], 15, ('x', 31), 15), ([98,178,125,73,196,192], 0, ('x', 16), 1), ([98,50,125,75,196,204], 9, ('x', 20), 3), ([98,18,125,205,196,197], 8, ('x', 29), 13), ([98,178,125,78,196,251], 7, ('x', 19), 6), ([98,178,125,76,196,221], 3, ('x', 21), 4), ([98,50,125,74,196,230], 12, ('x', 22), 2), ([98,178,125,73,196,201], 1, ('x', 17), 1), ([98,146,125,73,196,232], 5, ('x', 24), 1), ([98,50,125,79,196,208], 10, ('x', 16), 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpconflictd", ("x", a), b, 4, cc, 6))
                base = [98,178,125,74,196,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(2,253),(2,124),(2,126),(2,127),(2,117),(2,121),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,195),(4,197),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C, 0x01, 0x8000]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
                    m.step(dec(mod, [98,178,125,74,196,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
                    m.step(dec(mod, [98,178,125,202,196,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_d(OLD), 31: pack_d(SRCB)})
                m.step(dec(mod, [98,18,125,207,196,255])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_d(OLD), 16: pack_d(SRC)})
                m.step(dec(mod, [98,178,125,73,196,192])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_d(OLD), 20: pack_d(SRCB)})
                m.step(dec(mod, [98,50,125,75,196,204])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_d(OLD), 29: pack_d(SRC)})
                m.step(dec(mod, [98,18,125,205,196,197])); self.assertEqual(m.zmm[8], model(SRC, OLD, ALL, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,196,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [conflict(SRC, i) for i in range(16)])
            # lane 0 never conflicts; lane 2 repeats lane 0; lane 5 repeats lanes 0,2
            self.assertEqual(unpack_d(m.zmm[2])[:6], [0, 0, 0b001, 0, 0b010, 0b101])
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_d(SRCB)})
            m.step(dec(mod, [98,178,125,74,196,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [(1 << i) - 1 for i in range(16)])
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_d(SRCC)})
            m.step(dec(mod, [98,178,125,74,196,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,196,209])); self.assertEqual(m.zmm[2], pack_d(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,202,196,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,196,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [OLD[i] if i % 2 == 0 else conflict(SRC, i) for i in range(16)])
            m = machine(mod, k={2: 0x8001}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,196,209]))
            want = list(OLD); want[0] = 0; want[15] = conflict(SRC, 15)
            self.assertEqual(unpack_d(m.zmm[2]), want)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,202,196,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [0 if i % 2 == 0 else conflict(SRC, i) for i in range(16)])
if __name__ == "__main__": unittest.main()
