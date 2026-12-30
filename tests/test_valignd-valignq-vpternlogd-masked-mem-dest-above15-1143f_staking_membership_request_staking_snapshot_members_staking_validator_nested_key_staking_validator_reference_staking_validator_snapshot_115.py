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

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

OLD = [0xA0000000 + i for i in range(16)]
S2 = [0xB0000000 + i for i in range(16)]
MEM = [0xC0000000 + i for i in range(16)]
def pack32(vals): return sum(v << (32 * i) for i, v in enumerate(vals))
def elems(vals, elem):
    return [sum(vals[elem // 4 * i + j] << (32 * j) for j in range(elem // 4))
            for i in range(64 // elem)]
def model(kind, mask, width, zero, imm):
    elem = 8 if kind == 1 else 4
    lanes = width // elem
    oe, se, me = elems(OLD, elem), elems(S2, elem), elems(MEM, elem)
    out = 0
    for i in range(lanes):
        if (mask >> i) & 1:
            if kind == 2:
                a, b, c = OLD[i], S2[i], MEM[i]
                v = 0
                for bit in range(32):
                    idx = ((a >> bit & 1) << 2) | ((b >> bit & 1) << 1) | (c >> bit & 1)
                    v |= ((imm >> idx) & 1) << bit
            else:
                combined = me[:lanes] + se[:lanes]
                v = combined[i + imm % lanes]
        elif zero: v = 0
        else: v = oe[i]
        out |= v << (8 * elem * i)
    return out

class MaskedMemDestAbove15ValigndValignqVpternlogd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x6D, 0x02, 0x03, 0x48, 0x01, 0x05], "valignd", 17, ("m", 0, None, 1, 16, False), 16, 2 | 5 << 8 | 18 << 16, 8),
                    ([0x62, 0xE3, 0x65, 0x2A, 0x03, 0x48, 0x01, 0x85], "valignd", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 0x85 << 8 | 3 << 16, 8),
                    ([0x62, 0xE3, 0x6D, 0x42, 0x03, 0x48, 0x01, 0x11], "valignd", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 17 << 8 | 18 << 16, 8),
                    ([0x62, 0x23, 0xAD, 0x83, 0x03, 0x4C, 0x81, 0x01, 0x01], "valignq", 25, ("m", 1, 8, 4, 16, False), 16, 3 | 8 | 64 | 1 << 8 | 26 << 16, 9),
                    ([0x62, 0x23, 0xAD, 0xA3, 0x03, 0x4C, 0x81, 0x01, 0x03], "valignq", 25, ("m", 1, 8, 4, 32, False), 32, 3 | 8 | 16 | 64 | 3 << 8 | 26 << 16, 9),
                    ([0x62, 0x63, 0x8D, 0xC7, 0x03, 0x38, 0x09], "valignq", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 64 | 9 << 8 | 30 << 16, 7),
                    ([0x62, 0xE3, 0x6D, 0x02, 0x25, 0x48, 0x01, 0x96], "vpternlogd", 17, ("m", 0, None, 1, 16, False), 16, 2 | 128 | 0x96 << 8 | 18 << 16, 8),
                    ([0x62, 0x23, 0x2D, 0xA3, 0x25, 0x4C, 0x81, 0x01, 0x96], "vpternlogd", 25, ("m", 1, 8, 4, 32, False), 32, 3 | 8 | 16 | 128 | 0x96 << 8 | 26 << 16, 9),
                    ([0x62, 0x63, 0x0D, 0xC7, 0x25, 0x38, 0xE4], "vpternlogd", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128 | 0xE4 << 8 | 30 << 16, 7),
                    ([0x62, 0xE3, 0x55, 0x45, 0x03, 0x25, 0x10, 0, 0, 0, 0x02], "valignd", 20, ("m", None, None, 1, 27, False), 64, 5 | 32 | 2 << 8 | 21 << 16, 11),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x6D, 0x42, 0x03, 0x48, 0x01, 0x11]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEB),
                                 (2, 0x6C), (2, 0x6F), (2, 0x69),
                                 (3, 0x40), (3, 0x52), (3, 0x62),
                                 (4, 0x04), (4, 0x24), (4, 0x26), (4, 0xFF),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                bad.append([0x62, 0x63, 0x8D, 0xC7, 0x25, 0x38, 0xE4])  # vpternlogd W1
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                runs = [
                    ([0x62, 0xE3, 0x6D, 0x02, 0x03, 0x48, 0x01, 0x05], 17, 18, 2, 0x5, 16, model(0, 0x5, 16, False, 5)),
                    ([0x62, 0xE3, 0x65, 0x2A, 0x03, 0x48, 0x01, 0x85], 17, 3, 2, 0xA5, 32, model(0, 0xA5, 32, False, 0x85)),
                    ([0x62, 0xE3, 0x6D, 0x42, 0x03, 0x48, 0x01, 0x11], 17, 18, 2, 0xA5A5, 64, model(0, 0xA5A5, 64, False, 17)),
                    ([0x62, 0x23, 0xAD, 0x83, 0x03, 0x4C, 0x81, 0x01, 0x01], 25, 26, 3, 0x1, 16, model(1, 0x1, 16, True, 1)),
                    ([0x62, 0x23, 0xAD, 0xA3, 0x03, 0x4C, 0x81, 0x01, 0x03], 25, 26, 3, 0x5, 32, model(1, 0x5, 32, True, 3)),
                    ([0x62, 0x63, 0x8D, 0xC7, 0x03, 0x38, 0x09], 31, 30, 7, 0xA5, 0, model(1, 0xA5, 64, True, 9)),
                    ([0x62, 0xE3, 0x6D, 0x02, 0x25, 0x48, 0x01, 0x96], 17, 18, 2, 0x5, 16, model(2, 0x5, 16, False, 0x96)),
                    ([0x62, 0x23, 0x2D, 0xA3, 0x25, 0x4C, 0x81, 0x01, 0x96], 25, 26, 3, 0xA5, 32, model(2, 0xA5, 32, True, 0x96)),
                    ([0x62, 0x63, 0x0D, 0xC7, 0x25, 0x38, 0xE4], 31, 30, 7, 0x8001, 0, model(2, 0x8001, 64, True, 0xE4)),
                ]
                for raw, dest, src2, kreg, mask, addr, expected in runs:
                    m = machine(mod, zmm={dest: pack32(OLD), src2: pack32(S2)},
                                k={kreg: mask}, regs={1: 0, 8: 0},
                                mem={addr: (64, pack32(MEM))})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[dest], expected)
                    self.assertEqual(m.xmm[dest], expected & ((1 << 128) - 1))
if __name__ == "__main__":
    unittest.main()
