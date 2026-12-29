import sys, unittest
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

def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15Vmovupd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xFD, 0x4A, 0x10, 0x48, 0x01], "vmovupd", 17, ("m", 0, None, 1, 64, False), 64, 34, 7),
                    ([0x62, 0x21, 0xFD, 0xAB, 0x10, 0x4C, 0x81, 0x01], "vmovupd", 25, ("m", 1, 8, 4, 32, False), 32, 27, 8),
                    ([0x62, 0xE1, 0xFD, 0x09, 0x10, 0x00], "vmovupd", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0x61, 0xFD, 0x8F, 0x10, 0x38], "vmovupd", 31, ("m", 0, None, 1, 0, False), 16, 15, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xFD, 0x4A, 0x10, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xED), (2, 0xF9),
                                 (3, 0x5A), (3, 0x42), (3, 0x48), (3, 0x6A),
                                 (4, 0x28), (4, 0x11), (4, 0x6F),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [500 + i for i in range(8)]
                old = [900 + i for i in range(8)]
                m = machine(mod, zmm={17: packq(old)}, k={2: 0xA5},
                            mem={64: (64, packq(src))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x4A, 0x10, 0x48, 0x01]))
                exp = [src[i] if 0xA5 >> i & 1 else old[i] for i in range(8)]
                self.assertEqual(exp, [500, old[1], 502, old[3], old[4], 505, old[6], 507])
                self.assertEqual(m.zmm[17], packq(exp))
                self.assertEqual(m.xmm[17], packq(exp) & ((1 << 128) - 1))
                # ymm25{k3}{z} via SIB, zeroing, above width zeroed
                m = machine(mod, zmm={25: packq([900, 901, 902, 903]) | (0xFF << 300)}, k={3: 0x5},
                            regs={1: 0, 8: 0}, mem={32: (32, packq([500, 501, 502, 503]))})
                m.step(dec(mod, [0x62, 0x21, 0xFD, 0xAB, 0x10, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packq([500, 0, 502, 0]))
                # xmm16{k1=1} merging, above width zeroed
                m = machine(mod, zmm={16: packq([900, 901]) | (0xFF << 200)}, k={1: 1},
                            mem={0: (16, packq([500, 501]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0x10, 0x00]))
                self.assertEqual(m.zmm[16], packq([500, 901]))
                # xmm31{k7}{z} zeroing
                m = machine(mod, zmm={31: packq([900, 901])}, k={7: 0x2},
                            mem={0: (16, packq([500, 501]))})
                m.step(dec(mod, [0x62, 0x61, 0xFD, 0x8F, 0x10, 0x38]))
                self.assertEqual(m.zmm[31], packq([0, 501]))
if __name__ == "__main__":
    unittest.main()
