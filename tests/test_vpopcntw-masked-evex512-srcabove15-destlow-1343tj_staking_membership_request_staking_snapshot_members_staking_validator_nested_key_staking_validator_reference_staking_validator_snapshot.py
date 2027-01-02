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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def unpack_q(value):
    return [(value >> (16 * i)) & 0xFFFF for i in range(32)]
OLD = [0xA000 + i for i in range(32)]
SRC = [(0xFFFF >> (i % 17)) & 0xFFFF if i % 3 else (1 << (i % 16)) for i in range(32)]
SRCB = [0x8001 if i % 2 else 0x00FF for i in range(32)]
def model(src, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(bin(src[lane] & 0xFFFF).count("1"))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_q(out)
ALL = 0xFFFFFFFF
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,253,74,84,209], 2, ('x', 17), 2), ([98,178,253,202,84,209], 2, ('x', 17), 10), ([98,18,253,207,84,255], 15, ('x', 31), 15), ([98,178,253,73,84,192], 0, ('x', 16), 1), ([98,50,253,75,84,204], 9, ('x', 20), 3), ([98,18,253,205,84,197], 8, ('x', 29), 13), ([98,178,253,78,84,251], 7, ('x', 19), 6), ([98,178,253,76,84,221], 3, ('x', 21), 4), ([98,50,253,74,84,230], 12, ('x', 22), 2), ([98,178,253,73,84,201], 1, ('x', 17), 1), ([98,146,253,73,84,232], 5, ('x', 24), 1), ([98,50,253,79,84,208], 10, ('x', 16), 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpopcntw", ("x", a), b, 4, cc, 6))
                base = [98,178,253,74,84,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(2,252),(2,254),(2,255),(2,125),(2,237),(2,249),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,83),(4,85),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C, 0x01, 0x80000000]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,178,253,74,84,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,178,253,202,84,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(OLD), 31: pack_q(SRCB)})
                m.step(dec(mod, [98,18,253,207,84,255])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_q(OLD), 16: pack_q(SRC)})
                m.step(dec(mod, [98,178,253,73,84,192])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_q(OLD), 20: pack_q(SRCB)})
                m.step(dec(mod, [98,50,253,75,84,204])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_q(OLD), 29: pack_q(SRC)})
                m.step(dec(mod, [98,18,253,205,84,197])); self.assertEqual(m.zmm[8], model(SRC, OLD, ALL, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,84,209])); self.assertEqual(unpack_q(m.zmm[2]), [bin(v).count("1") for v in SRC])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,84,209])); self.assertEqual(m.zmm[2], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,202,84,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,84,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [OLD[i] if i % 2 == 0 else bin(SRC[i]).count("1") for i in range(32)])
            m = machine(mod, k={2: 0x80000001}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,84,209]))
            want = list(OLD); want[0] = bin(SRC[0]).count("1"); want[31] = bin(SRC[31]).count("1")
            self.assertEqual(unpack_q(m.zmm[2]), want)
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,202,84,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [0 if i % 2 == 0 else bin(SRC[i]).count("1") for i in range(32)])
            # per-word extremes: 0x0000->0, 0xFFFF->16, 0x8001->2, 0x00FF->8
            ext = [0x0000, 0xFFFF, 0x8001, 0x00FF] + [0x1234] * 28
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 17: pack_q(ext)})
            m.step(dec(mod, [98,178,253,74,84,209]))
            self.assertEqual(unpack_q(m.zmm[2])[:4], [0, 16, 2, 8])
if __name__ == "__main__": unittest.main()
