import struct, sys, unittest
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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [9223372036854775809, 18446744073709551615, 81985529216486895, 18364758544493064720, 9223372036854775808, 255, 12297829382473034410, 6148914691236517205]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            v = SRC[lane] - (1 << 64) if SRC[lane] >> 63 else SRC[lane]
            out.append((v >> min(imm, 63)) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 237, 74, 114, 225, 5], 2, ('x', 17), 82, 7), ([98, 177, 237, 202, 114, 225, 5], 2, ('x', 17), 90, 7), ([98, 145, 133, 207, 114, 231, 255], 15, ('x', 31), 4095, 7), ([98, 177, 253, 73, 114, 224, 0], 0, ('x', 16), 1, 7), ([98, 177, 181, 75, 114, 228, 63], 9, ('x', 20), 1011, 7), ([98, 145, 189, 205, 114, 229, 64], 8, ('x', 29), 1037, 7), ([98, 177, 197, 78, 114, 227, 1], 7, ('x', 19), 22, 7), ([98, 177, 229, 76, 114, 229, 8], 3, ('x', 21), 132, 7), ([98, 177, 157, 74, 114, 230, 127], 12, ('x', 22), 2034, 7), ([98, 177, 245, 73, 114, 225, 4], 1, ('x', 17), 65, 7), ([98, 145, 213, 73, 114, 224, 33], 5, ('x', 24), 529, 7), ([98, 177, 173, 79, 114, 224, 17], 10, ('x', 16), 279, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsraq", ("x", a), b, 8, cc, size))
                base = [98, 177, 237, 74, 114, 225, 5]
                bad = []
                for idx, val in [(1, 49), (1, 241), (1, 161), (1, 178), (1, 179), (1, 176), (1, 185), (1, 181), (2, 109), (2, 233), (2, 236), (2, 238), (2, 239), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 115), (4, 116), (4, 0), (4, 255), (5, 145), (5, 81), (5, 17), (5, 217), (5, 201), (5, 193), (5, 249)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 5, 8, 31, 63, 64, 65, 127, 255]:
                    for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, [98, 177, 237, 74, 114, 225, imm]))
                        self.assertEqual(m.zmm[2], model(OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[2], model(OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                        m.step(dec(mod, [98, 177, 237, 202, 114, 225, imm]))
                        self.assertEqual(m.zmm[2], model(OLD, mask, 1, imm), (imm, hex(mask)))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 133, 207, 114, 231, 255]))
                self.assertEqual(m.zmm[15], 0xffffffffffffffff0000000000000000ffffffffffffffffffffffffffffffff0000000000000000ffffffffffffffffffffffffffffffff)
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 253, 73, 114, 224, 0]))
                self.assertEqual(m.zmm[0], model(OLD, 0x55, 0, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 177, 181, 75, 114, 228, 63]))
                self.assertEqual(m.zmm[9], model(OLD, 0xAA, 0, 63))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 237, 74, 114, 225, 1]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0xc000000000000000, 0xffffffffffffffff, 0x91a2b3c4d5e6f7, 0xff6e5d4c3b2a1908, 0xc000000000000000, 0x7f, 0xd555555555555555, 0x2aaaaaaaaaaaaaaa])
            for imm in [64, 65, 255]:
                m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, [98, 177, 237, 74, 114, 225, imm])); self.assertEqual(m.zmm[2], 0xffffffffffffffff0000000000000000ffffffffffffffffffffffffffffffff0000000000000000ffffffffffffffffffffffffffffffff)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 237, 74, 114, 225, 5])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 237, 202, 114, 225, 5])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 237, 74, 114, 225, 8]))
            self.assertEqual(m.zmm[2], model(OLD, 128, 0, 8))
if __name__ == "__main__": unittest.main()
