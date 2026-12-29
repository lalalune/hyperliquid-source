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

def packi(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

MEM = [0x1000 + i for i in range(16)]
OLD = [0x9000 + i for i in range(16)]
MEMQ = [0x100000000000 + i for i in range(8)]
OLDQ = [0x900000000000 + i for i in range(8)]

class MaskedMemDestAbove15VmovapsVmovupsVmovapd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7C, 0x0A, 0x28, 0x48, 0x02], "vmovaps", 17, ("m", 0, None, 1, 32, False), 16, 2, 7),
                    ([0x62, 0x21, 0x7C, 0xAB, 0x10, 0x4C, 0x81, 0x02], "vmovups", 25, ("m", 1, 8, 4, 64, False), 32, 91, 8),
                    ([0x62, 0x61, 0xFD, 0xCF, 0x28, 0x38], "vmovapd", 31, ("m", 0, None, 1, 0, False), 64, 175, 6),
                    ([0x62, 0xE1, 0x7C, 0x09, 0x28, 0x00], "vmovaps", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE1, 0x7C, 0x2A, 0x10, 0x48, 0x01], "vmovups", 17, ("m", 0, None, 1, 32, False), 32, 82, 7),
                    ([0x62, 0xE1, 0xFD, 0x4A, 0x28, 0x48, 0x01], "vmovapd", 17, ("m", 0, None, 1, 64, False), 64, 162, 7),
                    ([0x62, 0xE1, 0xFD, 0x2A, 0x28, 0x48, 0x01], "vmovapd", 17, ("m", 0, None, 1, 32, False), 32, 146, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x0A, 0x28, 0x48, 0x02]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0xFC), (2, 0x7D), (2, 0x7E), (2, 0x74), (2, 0x78),
                                 (3, 0x1A), (3, 0x02), (3, 0x6A), (3, 0x08),
                                 (4, 0x29), (4, 0x11), (4, 0x2A),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                # vmovupd (P1=0xFD with opcode 0x10) is a different instruction
                bad.append([0x62, 0xE1, 0xFD, 0x0A, 0x10, 0x48, 0x02])
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vmovaps xmm17{k2=0x5}, [rax+32] merging per dword, upper zeroed
                m = machine(mod, zmm={17: packi(OLD[:4]) | (0xFF << 200)}, k={2: 0x5}, mem={32: (16, packi(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x0A, 0x28, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], packi([MEM[0], OLD[1], MEM[2], OLD[3]]))
                self.assertEqual(m.xmm[17], packi([MEM[0], OLD[1], MEM[2], OLD[3]]))
                # vmovups ymm25{k3=0x5A}{z}, [rcx+r8*4+64] zeroing via SIB
                m = machine(mod, zmm={25: packi(OLD[:8])}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={64: (32, packi(MEM[:8]))})
                m.step(dec(mod, [0x62, 0x21, 0x7C, 0xAB, 0x10, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], packi([MEM[i] if (0x5A >> i) & 1 else 0 for i in range(8)]))
                # vmovapd zmm31{k7=0x81}{z}, [rax] zeroing per qword
                m = machine(mod, zmm={31: packq(OLDQ)}, k={7: 0x81}, mem={0: (64, packq(MEMQ))})
                m.step(dec(mod, [0x62, 0x61, 0xFD, 0xCF, 0x28, 0x38]))
                self.assertEqual(m.zmm[31], packq([MEMQ[0]] + [0] * 6 + [MEMQ[7]]))
                # vmovapd zmm17{k2=0xA5}, [rax+64] merging per qword
                m = machine(mod, zmm={17: packq(OLDQ)}, k={2: 0xA5}, mem={64: (64, packq(MEMQ))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x4A, 0x28, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([MEMQ[i] if (0xA5 >> i) & 1 else OLDQ[i] for i in range(8)]))
                # vmovups ymm17{k2=0xFF}, [rax+32] merging
                m = machine(mod, zmm={17: packi(OLD[:8])}, k={2: 0xFF}, mem={32: (32, packi(MEM[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x2A, 0x10, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packi(MEM[:8]))
                # vmovaps xmm16{k1=0xF}, [rax] merging
                m = machine(mod, zmm={16: packi(OLD[:4])}, k={1: 0xF}, mem={0: (16, packi(MEM[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x09, 0x28, 0x00]))
                self.assertEqual(m.zmm[16], packi(MEM[:4]))
                # vmovapd ymm17{k2=0x5}, [rax+32] merging per qword, upper zeroed
                m = machine(mod, zmm={17: packq(OLDQ[:4]) | (0xFF << 300)}, k={2: 0x5}, mem={32: (32, packq(MEMQ[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x2A, 0x28, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([MEMQ[0], OLDQ[1], MEMQ[2], OLDQ[3]]))
if __name__ == "__main__":
    unittest.main()
