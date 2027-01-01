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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
IDX = [18446744073709551600, 1311768467463790321, 2, 9223372036854775811, 244, 165, 14, 127]
TB = [2459565876208275729, 4919131752702882611, 7378697629197489493, 9838263505692096375, 9920249030613615975, 6148914692668172970, 1085102596596760320, 14627333967099985921]
OLD = [17357386173842146663, 2623536861340474335, 281474976645120, 6510615556690126245, 10424652189165442680, 5429768265119182140, 15268030671317546436, 71870311972252245]
def model(idx, tb, old, mask, z):
    table = list(old) + list(tb)
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(table[idx[lane] & 0xF])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 126, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 126, 210], 2, ('x', 18), 282, 6), ([98, 50, 133, 199, 126, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 65, 126, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 67, 126, 204], 9, ('x', 20), 403, 6), ([98, 18, 221, 197, 126, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 126, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 126, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 126, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 126, 201], 1, ('x', 17), 273, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2q", ("x", a), b, 64, cc, size))
                base = [98, 178, 245, 66, 126, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 125), (4, 118), (4, 127), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 511]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(IDX), 18: pack(TB)})
                    m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TB, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, TB, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(IDX), 18: pack(TB)})
                    m.step(dec(mod, [98, 178, 245, 194, 126, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TB, OLD, mask, 1), hex(mask))
                for idx in ([0]*8, [15]*8, [8,9,10,11,12,13,14,15], [7,6,5,4,3,2,1,0], [0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87]):
                    m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(idx), 18: pack(TB)})
                    m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
                    self.assertEqual(m.zmm[2], model(idx, TB, OLD, 0xFF, 0), repr(idx))
                m = machine(mod, k={7: 0xF0}, zmm={15: pack(OLD), 31: pack(IDX), 16: pack(TB)})
                m.step(dec(mod, [98, 50, 133, 199, 126, 248]))
                self.assertEqual(m.zmm[15], model(IDX, TB, OLD, 0xF0, 1))
                m = machine(mod, k={1: 0x3C}, zmm={0: pack(OLD), 16: pack(IDX), 31: pack(TB)})
                m.step(dec(mod, [98, 146, 253, 65, 126, 199]))
                self.assertEqual(m.zmm[0], model(IDX, TB, OLD, 0x3C, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 25: pack(IDX), 20: pack(TB)})
                m.step(dec(mod, [98, 50, 181, 67, 126, 204]))
                self.assertEqual(m.zmm[9], model(IDX, TB, OLD, 0xAA, 0))
                # alias: index source == table B (zmm17), read before write
                m = machine(mod, k={1: 0xB0}, zmm={1: pack(OLD), 17: pack(IDX)})
                m.step(dec(mod, [98, 178, 245, 65, 126, 201]))
                self.assertEqual(m.zmm[1], model(IDX, IDX, OLD, 0xB0, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack([0,1,2,3,4,5,6,7]), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack([8,9,10,11,12,13,14,15]), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
            self.assertEqual(m.zmm[2], pack(TB))
            m = machine(mod, k={2: 0x0F}, zmm={2: pack(OLD), 17: pack([15]*8), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
            self.assertEqual(m.zmm[2], pack([TB[7]] * 4 + OLD[4:]))
if __name__ == "__main__": unittest.main()
