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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
TABLE = [(i * 0x11111111 + 0x1000) & 0xFFFFFFFF for i in range(16)]
TABLEB = [(0xDEAD0000 + i * 7) & 0xFFFFFFFF for i in range(16)]
IDX = [0, 1, 15, 16, 17, 31, 32, 255, 0xFFFFFFF0, 0x12345678, 14, 30, 46, 62, 3, 0x8000000F]
OLD = [(0xA5000000 + i) & 0xFFFFFFFF for i in range(16)]
def model(table, idx, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append((idx[lane] + table[lane]) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,93,66,254,204], 17, ('x', 4), 322), ([98,225,93,194,254,204], 17, ('x', 4), 330), ([98,225,125,65,254,192], 16, ('x', 0), 257), ([98,65,5,199,254,255], 31, ('x', 15), 511), ([98,65,21,69,254,193], 24, ('x', 9), 469), ([98,225,117,67,254,226], 20, ('x', 2), 275), ([98,193,53,196,254,211], 18, ('x', 11), 412), ([98,225,109,70,254,255], 23, ('x', 7), 294), ([98,65,77,193,254,230], 28, ('x', 14), 361), ([98,193,13,71,254,216], 19, ('x', 8), 487), ([98,97,85,194,254,211], 26, ('x', 3), 346), ([98,65,37,69,254,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpaddd", ("x", a), b, 64, cc, 6))
                base = [98,225,93,66,254,204]
                bad = []
                for idx, val in [(1,241),(1,226),(1,224),(1,161),(1,233),(1,229),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,22),(4,0),(4,255),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(IDX), 4: pack(TABLE)})
                    m.step(dec(mod, [98,225,93,66,254,204]))
                    self.assertEqual(m.zmm[17], model(TABLE, IDX, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(TABLE, IDX, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(IDX), 4: pack(TABLE)})
                    m.step(dec(mod, [98,225,93,194,254,204]))
                    self.assertEqual(m.zmm[17], model(TABLE, IDX, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(TABLE)})
                m.step(dec(mod, [98,65,5,199,254,255])); self.assertEqual(m.zmm[31], model(TABLE, OLD, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(TABLE)})
                m.step(dec(mod, [98,225,125,65,254,192])); self.assertEqual(m.zmm[16], model(TABLE, OLD, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack(OLD), 29: pack(IDX), 9: pack(TABLEB)})
                m.step(dec(mod, [98,65,21,69,254,193])); self.assertEqual(m.zmm[24], model(TABLEB, IDX, OLD, 0xAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old dwords
                m = machine(mod, k={2: ALL}, zmm={17: pack(IDX), 4: pack(TABLE)})
                m.step(dec(mod, [98,225,117,66,254,204])); self.assertEqual(m.zmm[17], model(TABLE, IDX, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(IDX), 4: pack(TABLE)})
                m.step(dec(mod, [98,225,117,66,254,204])); self.assertEqual(m.zmm[17], model(TABLE, IDX, IDX, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(IDX), 4: pack(TABLE)})
            m.step(dec(mod, [98,225,93,66,254,204]))
            self.assertEqual(m.zmm[17], model(TABLE, IDX, OLD, ALL, 0))
            # wrapping: 0xFFFFFFFF + 1 == 0, 0x80000000 + 0x80000000 == 0
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack([0xFFFFFFFF, 0x80000000] + [0] * 14), 4: pack([1, 0x80000000] + [0] * 14)})
            m.step(dec(mod, [98,225,93,66,254,204]))
            self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0)
            self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, 0)
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(IDX), 4: pack(TABLE)})
            m.step(dec(mod, [98,225,93,66,254,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(IDX), 4: pack(TABLE)})
            m.step(dec(mod, [98,225,93,194,254,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD), 20: pack(IDX), 4: pack(TABLE)})
            m.step(dec(mod, [98,225,93,66,254,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, (IDX[15] + TABLE[15]) & 0xFFFFFFFF)
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
