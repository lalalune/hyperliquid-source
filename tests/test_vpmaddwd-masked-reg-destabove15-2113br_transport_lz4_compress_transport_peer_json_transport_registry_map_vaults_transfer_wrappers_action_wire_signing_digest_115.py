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

def pack16(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (16 * i)
    return out

def pack32(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def model(a, b, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1:
            out.append((a[2*i]*b[2*i] + a[2*i+1]*b[2*i+1]) & 0xFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i] & 0xFFFFFFFF)
    return pack32(out)

class MaskedRegDestAbove15Vpmaddwd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x65, 0x0A, 0xF5, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x21, 0x7D, 0x0F, 0xF5, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE1, 0x05, 0x09, 0xF5, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE1, 0x65, 0x8A, 0xF5, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x01, 0x75, 0x03, 0xF5, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x41, 0x05, 0x85, 0xF5, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA1, 0x7D, 0x06, 0xF5, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmaddwd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE1, 0x65, 0x0A, 0xF5, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x2A), (3, 0x4A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0xF4), (4, 0xD5), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a = [-32768, 32767, -1, 2, 12345, -23456, 0, -32768]
                b = [-32768, -32768, 32767, -3, -1111, 2222, 9999, 1]
                old = [100, -200, 300, -400]
                for mask in range(16):
                    m = machine(mod, k={2: mask},
                                xmm={17: pack32(old), 3: pack16(a), 4: pack16(b)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x0A, 0xF5, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 0), mask)
                    m = machine(mod, k={2: mask},
                                xmm={17: pack32(old), 3: pack16(a), 4: pack16(b)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x8A, 0xF5, 0xCC]))
                    self.assertEqual(m.xmm[17], model(a, b, old, mask, 1), mask)
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 0xF}, xmm={17: pack16(b), 3: pack16(a)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x0A, 0xF5, 0xC9]))
                self.assertEqual(m.xmm[17], model(a, b, [0,0,0,0], 0xF, 0))
                m = machine(mod, k={2: 0x5}, xmm={17: pack16(a), 4: pack16(b)})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x02, 0xF5, 0xCC]))
                # masked-off lanes keep old dest dwords (packed words of a)
                old_alias = [(pack16(a) >> (32*i)) & 0xFFFFFFFF for i in range(4)]
                self.assertEqual(m.xmm[17], model(a, b, old_alias, 0x5, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 0xF}, xmm={25: pack32(old), 31: pack16(a), 8: pack16(b)})
                m.step(dec(mod, [0x62, 0x41, 0x05, 0x85, 0xF5, 0xC8]))
                self.assertEqual(m.xmm[25], model(a, b, old, 0xF, 1))
if __name__ == "__main__":
    unittest.main()
