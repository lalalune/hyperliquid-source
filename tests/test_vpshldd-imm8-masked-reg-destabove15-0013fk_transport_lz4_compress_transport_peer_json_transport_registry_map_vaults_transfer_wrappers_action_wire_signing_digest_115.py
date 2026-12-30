import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
import transport_registry_map_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402
import action_wire_signing_digest_115  # noqa: E402
MODULES = [transport_lz4_compress_115, transport_peer_json_115, transport_registry_map_115, vaults_transfer_wrappers_115, action_wire_signing_digest_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, mem=None, regs=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def model(src1, src2, old, mask, z, imm):
    count = imm & 31
    out = []
    for i in range(4):
        if mask >> i & 1:
            a, b = src1[i] & 0xFFFFFFFF, src2[i] & 0xFFFFFFFF
            out.append(a if not count else ((a << count) | (b >> (32 - count))) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15VpshlddImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x65, 0x0A, 0x71, 0xCC, 0x05], 17, ("x", 4), 3 | 5 << 5 | 2 << 13, 7),
                    ([0x62, 0x23, 0x65, 0x87, 0x71, 0xFC, 0x3F], 31, ("x", 20), 19 | 63 << 5 | 7 << 13 | 1 << 16, 7),
                    ([0x62, 0xE3, 0x7D, 0x09, 0x71, 0xC0, 0x01], 16, ("x", 0), 0 | 1 << 5 | 1 << 13, 7),
                    ([0x62, 0x03, 0x05, 0x0B, 0x71, 0xC7, 0x11], 24, ("x", 31), 15 | 17 << 5 | 3 << 13, 7),
                    ([0x62, 0x43, 0x3D, 0x8D, 0x71, 0xC9, 0x40], 25, ("x", 9), 8 | 64 << 5 | 5 << 13 | 1 << 16, 7),
                    ([0x62, 0xA3, 0x05, 0x06, 0x71, 0xE0, 0x00], 20, ("x", 16), 31 | 0 << 5 | 6 << 13, 7),
                    ([0x62, 0x83, 0x1D, 0x02, 0x71, 0xCF, 0xFF], 17, ("x", 31), 28 | 255 << 5 | 2 << 13, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshldd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0x65, 0x0A, 0x71, 0xCC, 0x05]
                bad = []
                for idx, val in [(1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xF3), (1, 0xEB), (1, 0xE7),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x08), (3, 0x1A), (3, 0x2A), (3, 0x4A), (3, 0x6A),
                                 (4, 0x70), (4, 0x72), (4, 0x73),
                                 (5, 0x0C), (5, 0x4C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src1 = [0x12345678, 0x80000000, 0xFFFFFFFF, 0x00000001]
                src2 = [0x9ABCDEF0, 0x00000001, 0x80000000, 0xFFFFFFFF]
                old = [0xA0000001, 0xA0000002, 0xA0000003, 0xA0000004]
                for mask in range(16):
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 3: pack(src1), 4: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0x65, 0x0A, 0x71, 0xCC, 0x05]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 0, 5), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(old), 3: pack(src1), 4: pack(src2)})
                    m.step(dec(mod, [0x62, 0xE3, 0x65, 0x8A, 0x71, 0xCC, 0x05]))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, mask, 1, 5), mask)
                for imm in (0, 1, 31, 32, 63, 255):
                    raw = [0x62, 0xE3, 0x65, 0x0A, 0x71, 0xCC, imm]
                    m = machine(mod, k={2: 0xF}, xmm={17: pack(old), 3: pack(src1), 4: pack(src2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.xmm[17], model(src1, src2, old, 0xF, 0, imm), imm)
                m = machine(mod, k={2: 0x5}, xmm={17: pack(src1), 4: pack(src2)})
                m.step(dec(mod, [0x62, 0xE3, 0x75, 0x02, 0x71, 0xCC, 0x05]))
                self.assertEqual(m.xmm[17], model(src1, src2, src1, 0x5, 0, 5))
                m = machine(mod, k={2: 0xA}, xmm={17: pack(src2), 3: pack(src1)})
                m.step(dec(mod, [0x62, 0xA3, 0x65, 0x0A, 0x71, 0xC9, 0x05]))
                self.assertEqual(m.xmm[17], model(src1, src2, src2, 0xA, 0, 5))
                m = machine(mod, k={5: 0x9}, xmm={25: pack(old), 8: pack(src1), 9: pack(src2)})
                m.step(dec(mod, [0x62, 0x43, 0x3D, 0x8D, 0x71, 0xC9, 0x40]))
                self.assertEqual(m.xmm[25], model(src1, src2, old, 0x9, 1, 64))
if __name__ == "__main__": unittest.main()
