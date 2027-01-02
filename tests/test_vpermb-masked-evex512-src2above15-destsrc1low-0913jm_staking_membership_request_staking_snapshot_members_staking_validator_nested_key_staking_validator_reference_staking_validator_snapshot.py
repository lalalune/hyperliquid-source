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
TABLE = [(i * 3 + 10) & 0xFF for i in range(64)]
TABLEB = [(200 - i * 2) & 0xFF for i in range(64)]
OLD = [(i * 5 + 7) & 0xFF for i in range(64)]
IDX = [0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 255, 32, 160, 96, 224, 17] + [(i * 37 + 11) & 0xFF for i in range(48)]
def model(table, idx, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(table[idx[lane] & 0x3F])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_bytes(out)
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 101, 74, 141, 209], 2, ('x', 17), 50), ([98, 178, 101, 202, 141, 209], 2, ('x', 17), 58), ([98, 18, 125, 207, 141, 255], 15, ('x', 31), 15), ([98, 178, 5, 73, 141, 192], 0, ('x', 16), 241), ([98, 50, 85, 75, 141, 204], 9, ('x', 20), 83), ([98, 18, 13, 205, 141, 197], 8, ('x', 29), 237), ([98, 178, 117, 78, 141, 251], 7, ('x', 19), 22), ([98, 178, 45, 76, 141, 221], 3, ('x', 21), 164), ([98, 50, 77, 74, 141, 230], 12, ('x', 22), 98), ([98, 178, 109, 73, 141, 201], 1, ('x', 17), 33), ([98, 146, 61, 73, 141, 232], 5, ('x', 24), 129), ([98, 50, 69, 79, 141, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermb", ("x", a), b, 1, cc, 6))
                base = [98,178,101,74,141,209]
                bad = []
                for idx, val in [(1,242),(1,177),(1,179),(1,162),(1,182),(2,229),(2,97),(2,100),(2,102),(2,103),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,140),(4,142),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD), 3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
                    m.step(dec(mod, [98,178,101,74,141,209]))
                    self.assertEqual(m.zmm[2], model(TABLE, IDX, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(TABLE, IDX, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD), 3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
                    m.step(dec(mod, [98,178,101,202,141,209]))
                    self.assertEqual(m.zmm[2], model(TABLE, IDX, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_bytes(OLD), 0: pack_bytes(IDX), 31: pack_bytes(TABLEB)})
                m.step(dec(mod, [98,18,125,207,141,255])); self.assertEqual(m.zmm[15], model(TABLEB, IDX, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack_bytes(OLD), 15: pack_bytes(IDX), 16: pack_bytes(TABLE)})
                m.step(dec(mod, [98,178,5,73,141,192])); self.assertEqual(m.zmm[0], model(TABLE, IDX, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack_bytes(OLD), 5: pack_bytes(IDX), 20: pack_bytes(TABLEB)})
                m.step(dec(mod, [98,50,85,75,141,204])); self.assertEqual(m.zmm[9], model(TABLEB, IDX, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_bytes(OLD), 14: pack_bytes(IDX), 29: pack_bytes(TABLE)})
                m.step(dec(mod, [98,18,13,205,141,197])); self.assertEqual(m.zmm[8], model(TABLE, IDX, OLD, ALL, 1))
                # dest aliases index source (zmm3): old dest bytes are also index, read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
                m.step(dec(mod, [98,178,101,74,141,217])); self.assertEqual(m.zmm[3], model(TABLE, IDX, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
                m.step(dec(mod, [98,178,101,74,141,217])); self.assertEqual(m.zmm[3], model(TABLE, IDX, IDX, 0xAAAAAAAAAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_bytes(OLD), 3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
            m.step(dec(mod, [98,178,101,74,141,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            # index & 63: 0->TABLE[0], 63->TABLE[63], 64->TABLE[0], 127->TABLE[63],
            # 128->TABLE[0], 191->TABLE[63], 192->TABLE[0], 255->TABLE[63]
            self.assertEqual(lanes[:11], [TABLE[0], TABLE[1], TABLE[63], TABLE[0], TABLE[1], TABLE[63], TABLE[0], TABLE[1], TABLE[63], TABLE[0], TABLE[63]])
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
            m.step(dec(mod, [98,178,101,74,141,209])); self.assertEqual(m.zmm[2], pack_bytes(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
            m.step(dec(mod, [98,178,101,202,141,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack_bytes(OLD), 3: pack_bytes(IDX), 17: pack_bytes(TABLE)})
            m.step(dec(mod, [98,178,101,74,141,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, model(TABLE, IDX, OLD, 1 << 63, 0) >> 504)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack_bytes(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
