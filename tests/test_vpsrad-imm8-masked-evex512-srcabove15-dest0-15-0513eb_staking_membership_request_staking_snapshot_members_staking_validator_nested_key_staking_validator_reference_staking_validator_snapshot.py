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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [1, 2147483648, 4294967295, 305419896, 65535, 4294901760, 2863311530, 1431655765, 0, 2147483647, 3221225472, 65537, 3735928559, 16909060, 2147483649, 3]
OLD = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567, 2684354568, 2684354569, 2684354570, 2684354571, 2684354572, 2684354573, 2684354574, 2684354575]
def model(old, mask, z, imm):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append((0xFFFFFFFF if SRC[lane] >> 31 else 0) if imm >= 32 else ((SRC[lane] - (1 << 32) if SRC[lane] >> 31 else SRC[lane]) >> imm) & 0xFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[lane])
    return pack(out)
class MaskedImm8Reg512SrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 109, 73, 114, 225, 5], 2, ('x', 17), 81, 7), ([98, 177, 109, 74, 114, 226, 5], 2, ('x', 18), 82, 7), ([98, 145, 125, 207, 114, 231, 32], 0, ('x', 31), 527, 7), ([98, 177, 5, 73, 114, 224, 0], 15, ('x', 16), 1, 7), ([98, 177, 101, 77, 114, 226, 31], 3, ('x', 18), 501, 7), ([98, 177, 93, 206, 114, 228, 1], 4, ('x', 20), 30, 7), ([98, 145, 85, 75, 114, 229, 255], 5, ('x', 29), 4083, 7), ([98, 145, 77, 76, 114, 224, 33], 6, ('x', 24), 532, 7), ([98, 145, 117, 207, 114, 231, 8], 1, ('x', 31), 143, 7), ([98, 177, 69, 73, 114, 224, 16], 7, ('x', 16), 257, 7), ([98, 177, 109, 75, 114, 229, 7], 2, ('x', 21), 115, 7), ([98, 177, 101, 202, 114, 230, 30], 3, ('x', 22), 490, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrad", ("x", a), b, 16, cc, size))
                base = [98, 177, 109, 73, 114, 225, 5]
                bad = []
                for idx, val in [(1, 0x31), (1, 0xF1), (1, 0xA1), (1, 0xB0), (1, 0xB2), (1, 0xB3), (1, 0xB5), (1, 0xB9), (2, 0xED), (2, 0x69), (2, 0x6C), (2, 0x6E), (2, 0x6F), (3, 0x09), (3, 0x29), (3, 0x69), (3, 0x59), (3, 0x41), (3, 0x48), (4, 113), (4, 115), (4, 0), (4, 255), (5, 0xF1), (5, 0xD1), (5, 0xF9), (5, 0x71), (5, 0xB1)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 5, 8, 16, 31, 32, 33, 255, 7]:
                    for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        for z in [0, 1]:
                            m = machine(mod, k={1: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                            raw = [98, 177, 109, 73 | (z << 7), 114, 225, imm]
                            m.step(dec(mod, raw))
                            self.assertEqual(m.zmm[2], model(OLD, mask, z, imm), (imm, hex(mask), z))
                            self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                m = machine(mod, k={7: 65535}, zmm={0: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 125, 207, 114, 231, 32]))
                self.assertEqual(m.zmm[0], model(OLD, 65535, 1, 32))
                m = machine(mod, k={1: 0x5555}, zmm={15: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 5, 73, 114, 224, 0]))
                self.assertEqual(m.zmm[15], model(OLD, 0x5555, 0, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={3: pack(OLD), 18: pack(SRC)})
                m.step(dec(mod, [98, 177, 101, 77, 114, 226, 31]))
                self.assertEqual(m.zmm[3], model(OLD, 0xAAAA, 0, 31))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={1: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 114, 225, 1]))
            self.assertEqual((m.zmm[2] >> 0) & 0xFFFFFFFF, 0)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, 0xC0000000)
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, 0x091A2B3C)
            m = machine(mod, k={1: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 114, 225, 31]))
            self.assertEqual((m.zmm[2] >> 0) & 0xFFFFFFFF, 0)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, 0xFFFFFFFF)
            for imm in [32, 33, 255]:
                m = machine(mod, k={1: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, [98, 177, 109, 73, 114, 225, imm])); self.assertEqual(m.zmm[2], model(OLD, 65535, 0, imm))
            m = machine(mod, k={1: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 114, 225, 5])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={1: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 201, 114, 225, 5])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={1: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 114, 225, 16]))
            self.assertEqual((m.zmm[2] >> (32 * 15)) & 0xFFFFFFFF, 0)
            self.assertEqual((m.zmm[2] >> 0) & 0xFFFFFFFF, OLD[0])
if __name__ == "__main__": unittest.main()
