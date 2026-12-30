import sys, unittest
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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(lo, hi): return (lo & 0xFFFFFFFFFFFFFFFF) | (hi & 0xFFFFFFFFFFFFFFFF) << 64

class MaskedSecondSourceAbove15Vpcmpq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB3, 0xF5, 0x0B, 0x1F, 0xD1, 0x5A], 2, 17, 0x5A | 3 << 8 | 1 << 11),
                    ([0x62, 0x93, 0xC5, 0x0F, 0x1F, 0xFF, 0xFF], 7, 31, 0xFF | 7 << 8 | 7 << 11),
                    ([0x62, 0xB3, 0xFD, 0x09, 0x1F, 0xC8, 0x00], 1, 16, 0 | 1 << 8),
                    ([0x62, 0x93, 0xBD, 0x0B, 0x1F, 0xD8, 0x01], 3, 24, 1 | 3 << 8 | 8 << 11),
                    ([0x62, 0x93, 0xB5, 0x0D, 0x1F, 0xE9, 0x02], 5, 25, 2 | 5 << 8 | 9 << 11),
                    ([0x62, 0xB3, 0xDD, 0x0E, 0x1F, 0xF4, 0x03], 6, 20, 3 | 6 << 8 | 4 << 11),
                ]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpq", ("k", a), ("x", b), 16, cc, 7))
                base = [0x62, 0xB3, 0xF5, 0x0B, 0x1F, 0xD1, 0x5A]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0x33), (1, 0xA3), (1, 0xB2), (1, 0xB7), (2, 0x75), (2, 0xF1), (2, 0xF4), (2, 0xFC), (3, 0x08), (3, 0x8B), (3, 0x2B), (3, 0x4B), (3, 0x03), (4, 0x20), (4, 0x1E), (5, 0x91), (5, 0x51), (5, 0x11)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                pairs = [((5, -3), (5, 7)), ((-1, 0), (1, 0)), ((-(1 << 63), (1 << 63) - 1), ((1 << 63) - 1, -(1 << 63)))]
                for (a0, a1), (b0, b1) in pairs:
                    for imm in range(8):
                        for mask in [0, 1, 2, 3, 0xFF]:
                            m = machine(mod, k={2: 0xFFFF, 3: mask}, xmm={1: pack(a0, a1), 17: pack(b0, b1)})
                            m.step(dec(mod, [0x62, 0xB3, 0xF5, 0x0B, 0x1F, 0xD1, imm]))
                            def hit(a, b):
                                return (a == b, a < b, a <= b, False, a != b, not a < b, not a <= b, True)[imm]
                            exp = (hit(a0, b0) | hit(a1, b1) << 1) & mask & 3
                            self.assertEqual(m.k[2], exp, (a0, a1, b0, b1, imm, mask))
                m = machine(mod, k={7: 3}, xmm={7: pack(1, 2), 31: pack(1, 2)})
                m.step(dec(mod, [0x62, 0x93, 0xC5, 0x0F, 0x1F, 0xFF, 0x00]))
                self.assertEqual(m.k[7], 3)
                m = machine(mod, k={1: 0}, xmm={0: pack(0, 0), 16: pack(0, 0)})
                m.step(dec(mod, [0x62, 0xB3, 0xFD, 0x09, 0x1F, 0xC8, 0xFF]))
                self.assertEqual(m.k[1], 0)
if __name__ == "__main__": unittest.main()
