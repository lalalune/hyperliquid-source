import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
MODULES = [staking_admission_gate115, staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (regs or {}).items(): m.regs[i] = v
    return m

SRC = ((0xFFFFFFFFFFFFFFD6) << 192) | (42 << 128) | ((0x10000000000000000 - 3000000000) << 64) | 3000000000
SRC2 = ((0x10000000000000000 - 2147483649) << 192) | (2147483648 << 128) | ((0x10000000000000000 - 2147483648) << 64) | 2147483647
SAT = [0x7FFFFFFF, 0x80000000, 42, 0xFFFFFFD6]
OLD = [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]

class MaskedMemDestSrcAbove15Vpmovsqd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7E, 0x2A, 0x25, 0x08], ("m", 0, None, 1, 0, False), 17, 2, 6),
                    ([0x62, 0x62, 0x7E, 0x2B, 0x25, 0x50, 0x01], ("m", 0, None, 1, 16, False), 26, 3, 7),
                    ([0x62, 0x62, 0x7E, 0x2F, 0x25, 0xBC, 0x8B, 0x08, 0x00, 0x00, 0x00], ("m", 3, 1, 4, 8, False), 31, 7, 11),
                    ([0x62, 0xE2, 0x7E, 0x29, 0x25, 0x00], ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0x7E, 0x2A, 0x25, 0x28], ("m", 0, None, 1, 0, False), 21, 2, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsqd", a, ("x", b), 16, cc, size))
                base = [0x62, 0xE2, 0x7E, 0x2A, 0x25, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1), (1, 0xE7),
                                 (2, 0xFE), (2, 0x76), (2, 0x7D), (2, 0x7C), (2, 0x7F),
                                 (3, 0xAA), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28),
                                 (4, 0x24), (4, 0x26), (4, 0x35), (4, 0x15),
                                 (5, 0xC8), (5, 0xE8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 1, 2, 3, 4, 5, 8, 0xC, 0xF, 0x10, 0x1F, 0xFF]:
                    m = machine(mod, zmm={17: SRC}, k={2: mask}, regs={0: 0x1000})
                    for i in range(4): m.memory.write(0x1000 + 4 * i, 4, OLD[i])
                    m.step(dec(mod, [0x62, 0xE2, 0x7E, 0x2A, 0x25, 0x08]))
                    exp = sum((SAT[i] if mask >> i & 1 else OLD[i]) << (32 * i) for i in range(4))
                    self.assertEqual(m.memory.read(0x1000, 16), exp, mask)
                m = machine(mod, zmm={31: SRC2}, k={7: 0xF}, regs={3: 0x2000, 1: 0x10})
                m.memory.write(0x2048, 16, 0)
                m.step(dec(mod, [0x62, 0x62, 0x7E, 0x2F, 0x25, 0xBC, 0x8B, 0x08, 0x00, 0x00, 0x00]))
                self.assertEqual(m.memory.read(0x2048, 16), 0x800000007FFFFFFF800000007FFFFFFF)
if __name__ == "__main__":
    unittest.main()
