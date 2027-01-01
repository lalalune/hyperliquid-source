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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [2684354560, 2701197569, 2718040578, 2734883587, 2751726596, 2768569605, 2785412614, 2802255623, 2819098632, 2835941641, 2852784650, 2869627659, 2886470668, 2903313677, 2920156686, 2936999695]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(16):
        sel = (lane & ~3) | (imm >> (2 * (lane & 3)) & 3)
        if mask >> lane & 1: out.append(src[sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,125,74,112,210,27],2,18,434),([98,177,125,202,112,210,27],2,18,442),([98,17,125,207,112,255,228],15,31,3663),([98,177,125,73,112,192,0],0,16,1),([98,49,125,75,112,204,255],9,20,4083),([98,17,125,205,112,197,78],8,29,1261),([98,177,125,78,112,251,57],7,19,918),([98,177,125,76,112,221,141],3,21,2260),([98,49,125,74,112,230,114],12,22,1826),([98,177,125,73,112,201,177],1,17,2833),([98,145,125,73,112,232,39],5,24,625),([98,49,125,79,112,208,216],10,16,3463)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufd", ("x", a), ("x", b), 16, cc, 7))
                base = [98,177,125,74,112,210,27]
                bad = []
                for idx, val in [(1,241),(1,161),(1,176),(1,178),(1,185),(1,181),(2,253),(2,124),(2,126),(2,61),(2,117),(2,93),(3,2),(3,34),(3,106),(3,90),(3,66),(3,72),(4,111),(4,113),(5,18),(5,82),(5,146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x1B,0xE4,0x00,0xFF,0x4E,0x39,0x8D,0x72,0xB1,0x27]:
                    for mask in [0,65535,0xAAAA,0x5555,0x8001,0x00FF,0xFF00,0x3C3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, [98,177,125,74,112,210,imm]))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, imm), (hex(imm),hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, [98,177,125,202,112,210,imm]))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, imm), (hex(imm),hex(mask)))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98,17,125,207,112,255,228])); self.assertEqual(m.zmm[15], pack(SRC))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98,177,125,73,112,192,0])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98,49,125,75,112,204,255])); self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0, 255))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98,17,125,205,112,197,78])); self.assertEqual(m.zmm[8], model(SRC, OLD, 65535, 1, 0x4E))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x1B reverses dwords within each 128-bit lane only
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98,177,125,74,112,210,0x1B]))
            lanes = [(m.zmm[2] >> (32*i)) & ((1<<32)-1) for i in range(16)]
            self.assertEqual(lanes[:4], [SRC[3],SRC[2],SRC[1],SRC[0]])
            self.assertEqual(lanes[4:8], [SRC[7],SRC[6],SRC[5],SRC[4]])
            self.assertEqual(lanes[15], SRC[12])
            # imm 0xE4 identity, 0x00 broadcasts lane dword0, 0xFF lane dword3
            for imm, exp in [(0xE4, SRC), (0x00, [SRC[i & ~3] for i in range(16)]), (0xFF, [SRC[(i & ~3)|3] for i in range(16)])]:
                m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
                m.step(dec(mod, [98,177,125,74,112,210,imm])); self.assertEqual(m.zmm[2], pack(exp))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98,177,125,74,112,210,0x1B])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98,177,125,202,112,210,0x1B])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98,177,125,74,112,210,0x1B]))
            self.assertEqual((m.zmm[2] >> 480) & ((1<<32)-1), SRC[12])
            self.assertEqual(m.zmm[2] & ((1<<480)-1), pack(OLD) & ((1<<480)-1))
if __name__ == "__main__": unittest.main()
