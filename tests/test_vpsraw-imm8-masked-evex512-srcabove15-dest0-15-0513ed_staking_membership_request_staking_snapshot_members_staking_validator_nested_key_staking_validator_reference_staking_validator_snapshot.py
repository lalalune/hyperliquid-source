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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC = [1, 32768, 65535, 4660, 32769, 32767, 43690, 21845, 0, 65280, 255, 49152, 57005, 258, 65534, 3, 16384, 45056, 3855, 61680, 32512, 33023, 4661, 60875, 2, 32770, 16383, 49153, 39612, 25923, 65535, 1]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975, 40976, 40977, 40978, 40979, 40980, 40981, 40982, 40983, 40984, 40985, 40986, 40987, 40988, 40989, 40990, 40991]
def model(old, mask, z, imm):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            val = SRC[lane]
            sval = val - 0x10000 if val & 0x8000 else val
            out.append((0xFFFF if sval < 0 else 0) if imm >= 16 else (sval >> imm) & 0xFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[lane])
    return pack(out)
class MaskedImm8Reg512SrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 109, 73, 113, 225, 5], 2, ('x', 17), 81, 7), ([98, 177, 109, 74, 113, 226, 5], 2, ('x', 18), 82, 7), ([98, 145, 125, 207, 113, 231, 16], 0, ('x', 31), 271, 7), ([98, 177, 5, 73, 113, 224, 0], 15, ('x', 16), 1, 7), ([98, 177, 101, 77, 113, 226, 15], 3, ('x', 18), 245, 7), ([98, 177, 93, 206, 113, 228, 1], 4, ('x', 20), 30, 7), ([98, 145, 85, 75, 113, 229, 255], 5, ('x', 29), 4083, 7), ([98, 145, 77, 76, 113, 224, 17], 6, ('x', 24), 276, 7), ([98, 145, 117, 207, 113, 231, 8], 1, ('x', 31), 143, 7), ([98, 177, 69, 73, 113, 224, 16], 7, ('x', 16), 257, 7), ([98, 177, 109, 75, 113, 229, 7], 2, ('x', 21), 115, 7), ([98, 177, 101, 202, 113, 230, 14], 3, ('x', 22), 234, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsraw", ("x", a), b, 32, cc, size))
                base = [98, 177, 109, 73, 113, 225, 5]
                bad = []
                for idx, val in [(1, 0x31), (1, 0xF1), (1, 0xA1), (1, 0xB0), (1, 0xB2), (1, 0xB3), (1, 0xB5), (1, 0xB9), (2, 0xED), (2, 0x69), (2, 0x6C), (2, 0x6E), (2, 0x6F), (3, 0x09), (3, 0x29), (3, 0x69), (3, 0x59), (3, 0x41), (3, 0x48), (4, 112), (4, 114), (4, 0), (4, 255), (5, 0xF1), (5, 0xD1), (5, 0xE9), (5, 0x61), (5, 0xA1)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 5, 7, 8, 14, 15, 16, 17, 255]:
                    for mask in [0, 4294967295, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        for z in [0, 1]:
                            m = machine(mod, k={1: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                            raw = [98, 177, 109, 73 | (z << 7), 113, 225, imm]
                            m.step(dec(mod, raw))
                            self.assertEqual(m.zmm[2], model(OLD, mask, z, imm), (imm, hex(mask), z))
                            self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                m = machine(mod, k={7: 4294967295}, zmm={0: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 145, 125, 207, 113, 231, 16]))
                self.assertEqual(m.zmm[0], model(OLD, 4294967295, 1, 16))
                m = machine(mod, k={1: 0x55555555}, zmm={15: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 177, 5, 73, 113, 224, 0]))
                self.assertEqual(m.zmm[15], model(OLD, 0x55555555, 0, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={3: pack(OLD), 18: pack(SRC)})
                m.step(dec(mod, [98, 177, 101, 77, 113, 226, 15]))
                self.assertEqual(m.zmm[3], model(OLD, 0xAAAAAAAA, 0, 15))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={1: 4294967295}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 113, 225, 1]))
            self.assertEqual((m.zmm[2] >> 0) & 0xFFFF, 0)
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xC000)
            self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, 0x091A)
            m = machine(mod, k={1: 4294967295}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 113, 225, 15]))
            self.assertEqual((m.zmm[2] >> 0) & 0xFFFF, 0)
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xFFFF)
            self.assertEqual((m.zmm[2] >> 80) & 0xFFFF, 0)
            for imm in [16, 17, 255]:
                m = machine(mod, k={1: 4294967295}, zmm={2: pack(OLD), 17: pack(SRC)})
                m.step(dec(mod, [98, 177, 109, 73, 113, 225, imm]))
                self.assertEqual((m.zmm[2] >> 0) & 0xFFFF, 0)
                self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xFFFF)
                self.assertEqual((m.zmm[2] >> 48) & 0xFFFF, 0)
                self.assertEqual(m.zmm[2], model(OLD, 4294967295, 0, imm))
            m = machine(mod, k={1: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 113, 225, 5])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={1: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 201, 113, 225, 5])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={1: 2147483648}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 109, 73, 113, 225, 0]))
            self.assertEqual((m.zmm[2] >> (16 * 31)) & 0xFFFF, SRC[31])
            self.assertEqual((m.zmm[2] >> 0) & 0xFFFF, OLD[0])
if __name__ == "__main__": unittest.main()
