import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_signer_front_115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import action_timed_router_115  # noqa: E402
import action_wire_nonce_admission_115  # noqa: E402
MODULES = [consensus_signer_front_115, evm_keccak_ripemd_115, hl_storage_owned_home_path_115, action_timed_router_115, action_wire_nonce_admission_115]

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
    for i, v in enumerate(vals):
        out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

def model(idx, src2, old, mask, z):
    table = list(old) + list(src2)
    out = []
    for i in range(2):
        if mask >> i & 1:
            out.append(table[idx[i] & 3])
        elif z:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out)

class MaskedRegDestAbove15Vpermt2q(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xE5, 0x0A, 0x7E, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x0F, 0x7E, 0xFB], 31, ("x", 19), 0 | 7 << 5, 6),
                    ([0x62, 0xE2, 0x85, 0x09, 0x7E, 0xC0], 16, ("x", 0), 15 | 1 << 5, 6),
                    ([0x62, 0xE2, 0xE5, 0x8A, 0x7E, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x02, 0xF5, 0x03, 0x7E, 0xC7], 24, ("x", 31), 17 | 3 << 5, 6),
                    ([0x62, 0x42, 0x85, 0x85, 0x7E, 0xC8], 25, ("x", 8), 31 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0xFD, 0x06, 0x7E, 0xE0], 20, ("x", 16), 16 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermt2q", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x0A, 0x7E, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7),
                                 (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x7D), (4, 0x7F), (4, 0x75),
                                 (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src2 = [0x3333333333333333, 0x4444444444444444]
                old = [0x1111111111111111, 0x2222222222222222]
                for idx in ([0, 1], [2, 3], [3, 2], [4, 5], [255, 6],
                            [0xFFFFFFFFFFFFFFFF, 0x8000000000000002]):
                    for mask in (0, 3, 1, 2):
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 3: pack(idx), 4: pack(src2)})
                        m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x7E, 0xCC]))
                        self.assertEqual(m.xmm[17], model(idx, src2, old, mask, 0), (idx, mask))
                        m = machine(mod, k={2: mask},
                                    xmm={17: pack(old), 3: pack(idx), 4: pack(src2)})
                        m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x8A, 0x7E, 0xCC]))
                        self.assertEqual(m.xmm[17], model(idx, src2, old, mask, 1), (idx, mask))
                idx = [2, 3]
                # dest aliases src2 (xmm17) and src1 (xmm17)
                m = machine(mod, k={2: 3}, xmm={17: pack(src2), 3: pack(idx)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x0A, 0x7E, 0xC9]))
                self.assertEqual(m.xmm[17], model(idx, src2, src2, 3, 0))
                m = machine(mod, k={2: 1}, xmm={17: pack(idx), 4: pack(src2)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x02, 0x7E, 0xCC]))
                self.assertEqual(m.xmm[17], model(idx, src2, idx, 1, 0))
                # src1 xmm31 / dest xmm25 zeroing endpoint
                m = machine(mod, k={5: 3}, xmm={25: pack(old), 31: pack(idx), 8: pack(src2)})
                m.step(dec(mod, [0x62, 0x42, 0x85, 0x85, 0x7E, 0xC8]))
                self.assertEqual(m.xmm[25], model(idx, src2, old, 3, 1))
if __name__ == "__main__":
    unittest.main()
