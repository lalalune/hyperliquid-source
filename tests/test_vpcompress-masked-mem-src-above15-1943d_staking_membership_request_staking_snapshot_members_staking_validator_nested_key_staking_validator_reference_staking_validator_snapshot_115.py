import sys, unittest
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
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, zmm=None, mem=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

class MaskedIntCompressMemSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x8B, 0x08], ("vpcompressd", ("m", 0, None, 1, 0, False), ("x", 17), 16, 130, 6)),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x8B, 0x48, 0x10], ("vpcompressd", ("m", 0, None, 1, 64, False), ("x", 17), 32, 146, 7)),
                    ([0x62, 0x62, 0x7D, 0x4F, 0x8B, 0x48, 0x10], ("vpcompressd", ("m", 0, None, 1, 64, False), ("x", 25), 64, 167, 7)),
                    ([0x62, 0xE2, 0xFD, 0x0B, 0x8B, 0x50, 0x08], ("vpcompressq", ("m", 0, None, 1, 64, False), ("x", 18), 16, 195, 7)),
                    ([0x62, 0xE2, 0xFD, 0x2B, 0x8B, 0x50, 0x08], ("vpcompressq", ("m", 0, None, 1, 64, False), ("x", 18), 32, 211, 7)),
                    ([0x62, 0x62, 0xFD, 0x4B, 0x8B, 0x50, 0x08], ("vpcompressq", ("m", 0, None, 1, 64, False), ("x", 26), 64, 227, 7)),
                    ([0x62, 0xE2, 0x7D, 0x49, 0x8B, 0x4C, 0x88, 0x04], ("vpcompressd", ("m", 0, 1, 4, 16, False), ("x", 17), 64, 161, 8)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x8B, 0x08]
                bad = []
                # source 0-15, m-mmmm, pp, vvvv, U, L'L=11, b, V',
                # aaa=0, z=1, expand opcode, register destination
                for idx, val in [(1, 0xF2), (1, 0xE3), (2, 0x7C), (2, 0x75),
                                 (2, 0x79), (3, 0x6A), (3, 0x1A), (3, 0x02),
                                 (3, 0x08), (3, 0x8A), (4, 0x88), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpcompressd [rax]{k2}, zmm17; mask 0x8005, tail unchanged
                vals = [100 + i for i in range(16)]
                m = machine(mod, k={2: 0x8005}, zmm={17: pack(vals, 32)},
                            mem={0: (16, pack([0xDEAD0000 + i for i in range(4)], 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x8B, 0x08]))
                self.assertEqual(m.memory.read(0, 16),
                    pack([100, 102, 115, 0xDEAD0003], 32))
                # vpcompressq [rax]{k3}, ymm18; mask 0b1010
                vals64 = [1000 + i for i in range(4)]
                m = machine(mod, k={3: 0xA}, zmm={18: pack(vals64, 64)},
                            mem={0: (24, pack([0xDEAD000000000000 + i for i in range(3)], 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2B, 0x8B, 0x10]))
                self.assertEqual(m.memory.read(0, 24),
                    pack([1001, 1003, 0xDEAD000000000002], 64))
                # vpcompressd [rax]{k1}, xmm25; mask 0b0101
                m = machine(mod, k={1: 5}, zmm={25: pack(vals[:4], 32)},
                            mem={0: (12, pack([0xDEAD0000 + i for i in range(3)], 32))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0x09, 0x8B, 0x08]))
                self.assertEqual(m.memory.read(0, 12),
                    pack([100, 102, 0xDEAD0002], 32))
                # vpcompressq [rax+64]{k3}, xmm18; mask 0b10, lane 1 only
                m = machine(mod, k={3: 2}, zmm={18: pack(vals64[:2], 64)},
                            mem={64: (16, pack([0xDEAD000000000000, 0xDEAD000000000001], 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x0B, 0x8B, 0x50, 0x08]))
                self.assertEqual(m.memory.read(64, 16),
                    pack([1001, 0xDEAD000000000001], 64))
                # mask 0 writes nothing
                m = machine(mod, k={2: 0}, zmm={17: pack(vals, 32)},
                            mem={0: (4, 0xDEAD0000)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x8B, 0x08]))
                self.assertEqual(m.memory.read(0, 4), 0xDEAD0000)

if __name__ == "__main__":
    unittest.main()
