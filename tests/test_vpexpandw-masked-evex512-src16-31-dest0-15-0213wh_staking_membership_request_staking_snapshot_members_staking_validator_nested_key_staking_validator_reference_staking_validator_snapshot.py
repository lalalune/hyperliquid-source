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
SRC = [4096, 4097, 4098, 4099, 4100, 4101, 4102, 4103, 4104, 4105, 4106, 4107, 4108, 4109, 4110, 4111, 4112, 4113, 4114, 4115, 4116, 4117, 4118, 4119, 4120, 4121, 4122, 4123, 4124, 4125, 4126, 4127]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975, 40976, 40977, 40978, 40979, 40980, 40981, 40982, 40983, 40984, 40985, 40986, 40987, 40988, 40989, 40990, 40991]
def model(src, old, mask, z):
    out = []; nxt = 0
    for lane in range(32):
        if mask >> lane & 1:
            out.append(src[nxt]); nxt += 1
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 253, 74, 98, 210], 2, 18, 2), ([98, 178, 253, 202, 98, 210], 2, 18, 10), ([98, 18, 253, 207, 98, 255], 15, 31, 15), ([98, 178, 253, 73, 98, 192], 0, 16, 1), ([98, 50, 253, 75, 98, 204], 9, 20, 3), ([98, 18, 253, 205, 98, 197], 8, 29, 13), ([98, 178, 253, 78, 98, 251], 7, 19, 6), ([98, 178, 253, 204, 98, 221], 3, 21, 12), ([98, 50, 253, 74, 98, 230], 12, 22, 2), ([98, 178, 253, 73, 98, 201], 1, 17, 1), ([98, 146, 253, 207, 98, 232], 5, 24, 15), ([98, 50, 253, 75, 98, 208], 10, 16, 3)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpexpandw", ("x", a), ("x", b), 2, cc, 6))
                for raw in [[98, 242, 253, 74, 98, 210], [98, 162, 253, 74, 98, 210], [98, 177, 253, 74, 98, 210], [98, 179, 253, 74, 98, 210], [98, 186, 253, 74, 98, 210], [98, 178, 125, 74, 98, 210], [98, 178, 245, 74, 98, 210], [98, 178, 252, 74, 98, 210], [98, 178, 254, 74, 98, 210], [98, 178, 255, 74, 98, 210], [98, 178, 237, 74, 98, 210], [98, 178, 253, 10, 98, 210], [98, 178, 253, 106, 98, 210], [98, 178, 253, 90, 98, 210], [98, 178, 253, 66, 98, 210], [98, 178, 253, 72, 98, 210], [98, 178, 253, 74, 99, 210], [98, 178, 253, 74, 97, 210], [98, 178, 253, 74, 0, 210], [98, 178, 253, 74, 255, 210], [98, 178, 253, 74, 98, 18], [98, 178, 253, 74, 98, 82], [98, 178, 253, 74, 98, 146], [102, 98, 178, 253, 74, 98, 210], [72, 98, 178, 253, 74, 98, 210]]:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 32) - 1, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x12345678, 1, 1 << 31]:
                    for z, raw in [(0, [98, 178, 253, 74, 98, 210]), (1, [98, 178, 253, 202, 98, 210])]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, z), (hex(mask), z))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, z) & ((1 << 128) - 1), (hex(mask), z))
                m = machine(mod, k={7: (1 << 32) - 1}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 207, 98, 255])); self.assertEqual(m.zmm[15], pack(SRC))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 253, 73, 98, 192])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 253, 75, 98, 204])); self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0x80000001}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 205, 98, 197])); self.assertEqual(m.zmm[8], model(SRC, OLD, 0x80000001, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 32) - 1}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 98, 210])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 98, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 202, 98, 210])); self.assertEqual(m.zmm[2], 0)
            # sparse mask: set lanes take SRC[0], SRC[1] in order, not SRC[lane]
            m = machine(mod, k={2: (1 << 31) | 2}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 202, 98, 210]))
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> (16 * 31)) & 0xFFFF, SRC[1])
            self.assertEqual(m.zmm[2] & 0xFFFF, 0)
            m = machine(mod, k={2: 0xF0F0F0F0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 98, 210]))
            self.assertEqual(m.zmm[2], model(SRC, OLD, 0xF0F0F0F0, 0))
if __name__ == "__main__": unittest.main()
