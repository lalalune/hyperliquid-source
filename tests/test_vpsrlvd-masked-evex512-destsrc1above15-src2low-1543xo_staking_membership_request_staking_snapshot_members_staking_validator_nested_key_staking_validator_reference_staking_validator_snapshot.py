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
def pack_dwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
DATA = [0x80000000, 0xFFFFFFFF, 0x12345678, 0x80000001, 0xDEADBEEF, 0x00000001, 0xA5A5A5A5, 0x7FFFFFFF, 0xFF00FF00, 0x0000FFFF, 0xFFFF0000, 0x01020304, 0xF0F0F0F0, 0x0F0F0F0F, 0xAAAAAAAA, 0x55555555]
CNT = [0, 1, 4, 31, 32, 33, 63, 64, 0xFFFFFFFF, 8, 16, 2, 30, 32, 7, 31]
OLD = [(0x11111111 * (i + 1)) & 0xFFFFFFFF for i in range(16)]
DATA2 = [((i * 0x9E3779B1) ^ 0x80000000) & 0xFFFFFFFF for i in range(16)]
def model(data, cnt, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append(0 if cnt[lane] >= 32 else (data[lane] & 0xFFFFFFFF) >> cnt[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_dwords(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,93,66,69,204], 17, ('x', 4), 322), ([98,226,93,194,69,204], 17, ('x', 4), 330), ([98,226,125,65,69,192], 16, ('x', 0), 257), ([98,66,5,199,69,255], 31, ('x', 15), 511), ([98,66,21,69,69,193], 24, ('x', 9), 469), ([98,226,117,67,69,226], 20, ('x', 2), 275), ([98,194,53,196,69,211], 18, ('x', 11), 412), ([98,226,109,70,69,255], 23, ('x', 7), 294), ([98,66,77,193,69,230], 28, ('x', 14), 361), ([98,194,13,71,69,216], 19, ('x', 8), 487), ([98,98,85,194,69,211], 26, ('x', 3), 346), ([98,66,37,69,69,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlvd", ("x", a), b, 16, cc, 6))
                base = [98,226,93,66,69,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(1,234),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,70),(4,117),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0xF0F0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_dwords(OLD), 20: pack_dwords(DATA), 4: pack_dwords(CNT)})
                    m.step(dec(mod, [98,226,93,66,69,204]))
                    self.assertEqual(m.zmm[17], model(DATA, CNT, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(DATA, CNT, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_dwords(OLD), 20: pack_dwords(DATA), 4: pack_dwords(CNT)})
                    m.step(dec(mod, [98,226,93,194,69,204]))
                    self.assertEqual(m.zmm[17], model(DATA, CNT, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_dwords(OLD), 15: pack_dwords(CNT)})
                m.step(dec(mod, [98,66,5,199,69,255])); self.assertEqual(m.zmm[31], model(OLD, CNT, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack_dwords(OLD), 0: pack_dwords(CNT)})
                m.step(dec(mod, [98,226,125,65,69,192])); self.assertEqual(m.zmm[16], model(OLD, CNT, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack_dwords(OLD), 29: pack_dwords(DATA2), 9: pack_dwords(CNT)})
                m.step(dec(mod, [98,66,21,69,69,193])); self.assertEqual(m.zmm[24], model(DATA2, CNT, OLD, 0xAAAA, 0))
                m = machine(mod, k={1: ALL}, zmm={28: pack_dwords(OLD), 22: pack_dwords(DATA2), 14: pack_dwords(CNT)})
                m.step(dec(mod, [98,66,77,193,69,230])); self.assertEqual(m.zmm[28], model(DATA2, CNT, OLD, ALL, 1))
                # dest aliases src1/data (zmm17): read before write
                m = machine(mod, k={2: ALL}, zmm={17: pack_dwords(DATA), 4: pack_dwords(CNT)})
                m.step(dec(mod, [98,226,117,66,69,204])); self.assertEqual(m.zmm[17], model(DATA, CNT, DATA, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack_dwords(DATA), 4: pack_dwords(CNT)})
                m.step(dec(mod, [98,226,117,66,69,204])); self.assertEqual(m.zmm[17], model(DATA, CNT, DATA, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack_dwords(OLD), 20: pack_dwords(DATA), 4: pack_dwords(CNT)})
            m.step(dec(mod, [98,226,93,66,69,204]))
            lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            # shift0 keeps, shift1 logical (sign bit cleared), shift31 -> 1,
            # counts 32/33/63/64/0xffffffff -> 0 (count not masked to 5 bits)
            self.assertEqual(lanes[:9], [0x80000000, 0x7FFFFFFF, 0x01234567, 1, 0, 0, 0, 0, 0])
            m = machine(mod, k={2: 0}, zmm={17: pack_dwords(OLD), 20: pack_dwords(DATA), 4: pack_dwords(CNT)})
            m.step(dec(mod, [98,226,93,66,69,204])); self.assertEqual(m.zmm[17], pack_dwords(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack_dwords(OLD), 20: pack_dwords(DATA), 4: pack_dwords(CNT)})
            m.step(dec(mod, [98,226,93,194,69,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack_dwords(OLD), 20: pack_dwords(DATA), 4: pack_dwords(CNT)})
            m.step(dec(mod, [98,226,93,66,69,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, 0)
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack_dwords(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
