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

def packb(vals): return sum((v & 0xFF) << (8 * i) for i, v in enumerate(vals))
def packw(vals): return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))
def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15Broadcast(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xFD, 0x4A, 0x59, 0x48, 0x01], "vpbroadcastq", 17, ("m", 0, None, 1, 8, False), 64, 34, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0x18, 0x4C, 0x81, 0x02], "vbroadcastss", 25, ("m", 1, 8, 4, 8, False), 32, 91, 8),
                    ([0x62, 0xE2, 0xFD, 0x4A, 0x19, 0x48, 0x01], "vbroadcastsd", 17, ("m", 0, None, 1, 8, False), 64, 162, 7),
                    ([0x62, 0x62, 0x7D, 0x8F, 0x18, 0x38], "vbroadcastss", 31, ("m", 0, None, 1, 0, False), 16, 79, 6),
                    ([0x62, 0xE2, 0xFD, 0x2A, 0x59, 0x48, 0x02], "vpbroadcastq", 17, ("m", 0, None, 1, 16, False), 32, 18, 7),
                    ([0x62, 0x22, 0xFD, 0xAB, 0x19, 0x4C, 0x81, 0x02], "vbroadcastsd", 25, ("m", 1, 8, 4, 16, False), 32, 155, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x4A, 0x59, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (2, 0xFC),
                                 (2, 0xFE), (2, 0xF9), (2, 0x7D), (2, 0xED), (3, 0x48),
                                 (3, 0x5A), (3, 0x42), (3, 0x6A), (4, 0x58), (4, 0x18), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                bad.append([0x62, 0xE2, 0xFD, 0x0A, 0x19, 0x48, 0x01])  # vbroadcastsd EVEX.128 invalid
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpbroadcastq zmm17{k2=0xA5}, [rax+8] merging, mask per qword, 8 memory bytes
                dest = [100 + i for i in range(8)]; srcq = 0x1122334455667788
                m = machine(mod, zmm={17: packq(dest)}, k={2: 0xA5}, mem={8: (8, srcq)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x4A, 0x59, 0x48, 0x01]))
                want = [srcq if (0xA5 >> i) & 1 else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], packq(want))
                self.assertEqual(m.xmm[17], packq(want) & ((1 << 128) - 1))
                # vbroadcastss ymm25{k3=5}{z}, [rcx+r8*4+8] zeroing, mask per dword, 4 memory bytes, NaN bit-exact
                m = machine(mod, zmm={25: packd(list(range(8)))}, k={3: 5}, regs={1: 0, 8: 0}, mem={8: (4, 0x7FC00001)})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0x18, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], packd([0x7FC00001 if (5 >> i) & 1 else 0 for i in range(8)]))
                # vbroadcastsd zmm17{k2=0x81}, [rax+8] merging, mask per qword, 8 memory bytes, NaN bit-exact
                destq = [200 + i for i in range(8)]
                m = machine(mod, zmm={17: packq(destq)}, k={2: 0x81}, mem={8: (8, 0x7FF8000000000001)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x4A, 0x19, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([0x7FF8000000000001] + destq[1:7] + [0x7FF8000000000001]))
                # vbroadcastss xmm31{k7=3}{z}, [rax] zeroing, mask per dword, 4 memory bytes
                m = machine(mod, zmm={31: packd([1] * 4)}, k={7: 3}, mem={0: (4, 0x3FC00000)})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x8F, 0x18, 0x38]))
                self.assertEqual(m.zmm[31], packd([0x3FC00000, 0x3FC00000, 0, 0]))
                # vpbroadcastq ymm17{k2=2}, [rax+16] merging, mask per qword, upper zeroed
                m = machine(mod, zmm={17: packq([11, 22, 33, 44]) | (0xFF << 300)}, k={2: 2}, mem={16: (8, 0xDEADBEEFCAFEBABE)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x59, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], packq([11, 0xDEADBEEFCAFEBABE, 33, 44]))
if __name__ == "__main__":
    unittest.main()
