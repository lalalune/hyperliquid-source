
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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0, 1, 18446744073709551615, 9007199254740993, 9007199254740995, 18437736874454810623, 9223372036854775807, 9223372036854775808]
SRC2 = [42, 18446744073709551574, 1000000000000000000, 17446744073709551616, 1152921504606847104, 1152921504606847360, 17293822569102704512, 1234567890123456789]
OLD = [13835058055282163712, 13835058055282163713, 13835058055282163714, 13835058055282163715, 13835058055282163716, 13835058055282163717, 13835058055282163718, 13835058055282163719]
def model(s1, old, mask, z):
    out = []
    for lane in range(8):
        raw = s1[lane] & ((1 << 64) - 1)
        value = raw - (1 << 64) if raw >> 63 else raw
        computed = struct.unpack("<Q", struct.pack("<d", float(value)))[0]
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 64) - 1))
    return pack64(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 254, 74, 230, 209], 2, ('x', 17), 2, 6), ([98, 177, 254, 202, 230, 209], 2, ('x', 17), 10, 6), ([98, 17, 254, 207, 230, 255], 15, ('x', 31), 15, 6), ([98, 177, 254, 73, 230, 192], 0, ('x', 16), 1, 6), ([98, 49, 254, 75, 230, 204], 9, ('x', 20), 3, 6), ([98, 17, 254, 205, 230, 197], 8, ('x', 29), 13, 6), ([98, 177, 254, 78, 230, 251], 7, ('x', 19), 6, 6), ([98, 177, 254, 76, 230, 221], 3, ('x', 21), 4, 6), ([98, 49, 254, 74, 230, 230], 12, ('x', 22), 2, 6), ([98, 177, 254, 73, 230, 201], 1, ('x', 17), 1, 6), ([98, 145, 254, 73, 230, 232], 5, ('x', 24), 1, 6), ([98, 49, 254, 79, 230, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtqq2pd", ("x", a), b, 8, cc, size))
                base = [98, 177, 254, 74, 230, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 126), (2, 253), (2, 252), (2, 255), (2, 238), (2, 190), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 231), (4, 229), (4, 234), (4, 230 - 16), (4, 44), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD), 17: pack64(SRC1), 18: pack64(SRC2)})
                    m.step(dec(mod, [98, 177, 254, 74, 230, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack64(OLD), 17: pack64(SRC1), 18: pack64(SRC2)})
                    m.step(dec(mod, [98, 177, 254, 202, 230, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack64(OLD), 31: pack64(SRC2)})
                m.step(dec(mod, [98, 17, 254, 207, 230, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack64(OLD), 16: pack64(SRC1)})
                m.step(dec(mod, [98, 177, 254, 73, 230, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack64(OLD), 29: pack64(SRC1), 20: pack64(SRC2)})
                m.step(dec(mod, [98, 49, 254, 75, 230, 204]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack64(OLD), 20: pack64(SRC1), 29: pack64(SRC2)})
                m.step(dec(mod, [98, 17, 254, 205, 230, 197]))
                self.assertEqual(m.zmm[8], model(SRC2, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack64(OLD), 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 254, 74, 230, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 0x3FF0000000000000, 0xBFF0000000000000, 0x4340000000000000, 0x4340000000000002, 0xC340000000000000, 0x43E0000000000000, 0xC3E0000000000000])
            self.assertEqual(m.zmm[2], model(SRC1, OLD, 0xFF, 0))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack64(OLD), 17: pack64(SRC2)})
            m.step(dec(mod, [98, 177, 254, 74, 230, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0x4045000000000000, 0xC045000000000000, 0x43ABC16D674EC800, 0xC3ABC16D674EC800, 0x43B0000000000000, 0x43B0000000000002, 0xC3B0000000000000, 0x43B12210F47DE981])
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 254, 74, 230, 209])); self.assertEqual(m.zmm[2], pack64(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack64(OLD), 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 254, 202, 230, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack64(OLD), 17: pack64(SRC1)})
            m.step(dec(mod, [98, 177, 254, 74, 230, 209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 0xC3E0000000000000)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
