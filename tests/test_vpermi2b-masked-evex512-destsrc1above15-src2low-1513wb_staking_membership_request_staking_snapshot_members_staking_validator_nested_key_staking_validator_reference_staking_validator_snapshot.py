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
def pack_bytes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
T1 = [(i * 3 + 10) & 0xFF for i in range(64)]
T2 = [(200 - i * 2) & 0xFF for i in range(64)]
T1B = [(i + 100) & 0xFF for i in range(64)]
IDX = [0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 255, 32, 160, 96, 224, 17] + [(i | 0x80) if i % 3 == 0 else (i | 0x40) if i % 3 == 1 else i for i in range(48)]
def model(t1, t2, idx, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            v = idx[lane]
            out.append(t2[v & 0x3F] if v & 0x40 else t1[v & 0x3F])
        elif z: out.append(0)
        else: out.append(idx[lane])
    return pack_bytes(out)
ALL = (1 << 64) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,93,66,117,204], 17, ('x', 4), 322), ([98,226,93,194,117,204], 17, ('x', 4), 330), ([98,226,125,65,117,192], 16, ('x', 0), 257), ([98,66,5,199,117,255], 31, ('x', 15), 511), ([98,66,21,69,117,193], 24, ('x', 9), 469), ([98,226,117,67,117,226], 20, ('x', 2), 275), ([98,194,53,196,117,211], 18, ('x', 11), 412), ([98,226,109,70,117,255], 23, ('x', 7), 294), ([98,66,77,193,117,230], 28, ('x', 14), 361), ([98,194,13,71,117,216], 19, ('x', 8), 487), ([98,98,85,194,117,211], 26, ('x', 3), 346), ([98,66,37,69,117,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2b", ("x", a), b, 64, cc, 6))
                base = [98,226,93,66,117,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(1,234),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,125),(4,118),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_bytes(IDX), 20: pack_bytes(T1), 4: pack_bytes(T2)})
                    m.step(dec(mod, [98,226,93,66,117,204]))
                    self.assertEqual(m.zmm[17], model(T1, T2, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(T1, T2, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_bytes(IDX), 20: pack_bytes(T1), 4: pack_bytes(T2)})
                    m.step(dec(mod, [98,226,93,194,117,204]))
                    self.assertEqual(m.zmm[17], model(T1, T2, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_bytes(IDX), 15: pack_bytes(T2)})
                m.step(dec(mod, [98,66,5,199,117,255])); self.assertEqual(m.zmm[31], model(IDX, T2, IDX, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack_bytes(IDX), 0: pack_bytes(T2)})
                m.step(dec(mod, [98,226,125,65,117,192])); self.assertEqual(m.zmm[16], model(IDX, T2, IDX, 0x5555555555555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA}, zmm={24: pack_bytes(IDX), 29: pack_bytes(T1B), 9: pack_bytes(T2)})
                m.step(dec(mod, [98,66,21,69,117,193])); self.assertEqual(m.zmm[24], model(T1B, T2, IDX, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={1: ALL}, zmm={28: pack_bytes(IDX), 22: pack_bytes(T1), 14: pack_bytes(T2)})
                m.step(dec(mod, [98,66,77,193,117,230])); self.assertEqual(m.zmm[28], model(T1, T2, IDX, ALL, 1))
                # dest aliases src1/table1 (zmm17): index bytes are also table1, read before write
                m = machine(mod, k={2: ALL}, zmm={17: pack_bytes(IDX), 4: pack_bytes(T2)})
                m.step(dec(mod, [98,226,117,66,117,204])); self.assertEqual(m.zmm[17], model(IDX, T2, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={17: pack_bytes(IDX), 4: pack_bytes(T2)})
                m.step(dec(mod, [98,226,117,66,117,204])); self.assertEqual(m.zmm[17], model(IDX, T2, IDX, 0xAAAAAAAAAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack_bytes(IDX), 20: pack_bytes(T1), 4: pack_bytes(T2)})
            m.step(dec(mod, [98,226,93,66,117,204]))
            lanes = [(m.zmm[17] >> (8 * i)) & 0xFF for i in range(64)]
            # idx mod 128: 0->T1[0], 63->T1[63], 64->T2[0] bit6 selects table2,
            # 127->T2[63], 128->T1[0] bit7 ignored, 191->T1[63], 192->T2[0], 255->T2[63]
            self.assertEqual(lanes[:11], [T1[0], T1[1], T1[63], T2[0], T2[1], T2[63], T1[0], T1[1], T1[63], T2[0], T2[63]])
            m = machine(mod, k={2: 0}, zmm={17: pack_bytes(IDX), 20: pack_bytes(T1), 4: pack_bytes(T2)})
            m.step(dec(mod, [98,226,93,66,117,204])); self.assertEqual(m.zmm[17], pack_bytes(IDX))
            m = machine(mod, k={2: 0}, zmm={17: pack_bytes(IDX), 20: pack_bytes(T1), 4: pack_bytes(T2)})
            m.step(dec(mod, [98,226,93,194,117,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={17: pack_bytes(IDX), 20: pack_bytes(T1), 4: pack_bytes(T2)})
            m.step(dec(mod, [98,226,93,66,117,204]))
            self.assertEqual((m.zmm[17] >> 504) & 0xFF, model(T1, T2, IDX, 1 << 63, 0) >> 504)
            self.assertEqual(m.zmm[17] & ((1 << 504) - 1), pack_bytes(IDX) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
