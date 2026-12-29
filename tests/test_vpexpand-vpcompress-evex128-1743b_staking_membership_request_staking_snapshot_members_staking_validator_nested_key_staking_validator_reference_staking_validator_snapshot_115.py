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

def machine(mod, xmm=None, mem=None, regs=None, k=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8; m.zmm = [0] * 16
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (xmm or {}).items(): m.xmm[i] = v; m.zmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

class IntExpandCompress128(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF2, 0x7D, 0x08, 0x89, 0xCA], ("vpexpandd", ("x", 1), ("x", 2), 16, 0, 6)),
                    ([0x62, 0xF2, 0x7D, 0x0A, 0x89, 0xCA], ("vpexpandd", ("x", 1), ("x", 2), 16, 2, 6)),
                    ([0x62, 0xF2, 0x7D, 0x8A, 0x89, 0x08], ("vpexpandd", ("x", 1), ("m", 0, None, 1, 0, False), 16, 10, 6)),
                    ([0x62, 0xF2, 0xFD, 0x0B, 0x89, 0x48, 0x02], ("vpexpandq", ("x", 1), ("m", 0, None, 1, 16, False), 16, 19, 7)),
                    ([0x62, 0xF2, 0x7D, 0x08, 0x8B, 0xD1], ("vpcompressd", ("x", 1), ("x", 2), 16, 128, 6)),
                    ([0x62, 0xF2, 0x7D, 0x8A, 0x8B, 0xD1], ("vpcompressd", ("x", 1), ("x", 2), 16, 138, 6)),
                    ([0x62, 0xF2, 0x7D, 0x0A, 0x8B, 0x08], ("vpcompressd", ("m", 0, None, 1, 0, False), ("x", 1), 16, 130, 6)),
                    ([0x62, 0xF2, 0xFD, 0x0B, 0x8B, 0x48, 0x02], ("vpcompressq", ("m", 0, None, 1, 16, False), ("x", 1), 16, 147, 7)),
                    ([0x62, 0xB2, 0x7D, 0x08, 0x89, 0x4C, 0x81, 0x04], ("vpexpandd", ("x", 1), ("m", 1, 8, 4, 16, False), 16, 0, 8)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xF2, 0x7D, 0x08, 0x89, 0xCA]
                bad = []
                for idx, val in [(1, 0xE2), (1, 0xF3), (2, 0x7C), (2, 0x75), (2, 0x79),
                                 (3, 0x28), (3, 0x48), (3, 0x18), (3, 0x00), (3, 0x80),
                                 (4, 0x8D), (4, 0x88)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [10, 11, 12, 13]; old = [0xA000, 0xA001, 0xA002, 0xA003]
                # vpexpandd xmm1{k2}, xmm2 merging, k2=0101, upper zeroed
                m = machine(mod, xmm={1: pack(old, 32), 2: pack(src, 32)}, k={2: 5})
                m.zmm[1] = (1 << 512) - 1
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x0A, 0x89, 0xCA]))
                self.assertEqual(m.xmm[1], pack([10, 0xA001, 11, 0xA003], 32))
                self.assertEqual(m.zmm[1], m.xmm[1])
                # zeroing form
                m = machine(mod, xmm={1: pack(old, 32), 2: pack(src, 32)}, k={2: 5})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x89, 0xCA]))
                self.assertEqual(m.xmm[1], pack([10, 0, 11, 0], 32))
                # vpexpandq xmm1{k3}, xmm2 merging, k3=10
                m = machine(mod, xmm={1: pack([0xA0, 0xA1], 64), 2: pack([100, 101], 64)}, k={3: 2})
                m.step(dec(mod, [0x62, 0xF2, 0xFD, 0x0B, 0x89, 0xCA]))
                self.assertEqual(m.xmm[1], pack([0xA0, 100], 64))
                # unmasked expand from memory
                m = machine(mod, xmm={1: pack(old, 32)}, mem={0: (16, pack(src, 32))})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x89, 0x08]))
                self.assertEqual(m.xmm[1], pack(src, 32))
                # vpcompressd xmm1{k2}, xmm2 merging then zeroing
                m = machine(mod, xmm={1: pack(old, 32), 2: pack(src, 32)}, k={2: 5})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x0A, 0x8B, 0xD1]))
                self.assertEqual(m.xmm[1], pack([10, 12, 0xA002, 0xA003], 32))
                m = machine(mod, xmm={1: pack(old, 32), 2: pack(src, 32)}, k={2: 5})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x8B, 0xD1]))
                self.assertEqual(m.xmm[1], pack([10, 12, 0, 0], 32))
                # unmasked compress register
                m = machine(mod, xmm={1: pack(old, 32), 2: pack(src, 32)})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x8B, 0xD1]))
                self.assertEqual(m.xmm[1], pack(src, 32))
                # vpcompressd [rax]{k2}, xmm1: packed store only, tail unchanged
                m = machine(mod, xmm={1: pack(src, 32)}, k={2: 5},
                            mem={0: (16, pack([0xDEAD00 + i for i in range(4)], 32))})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x0A, 0x8B, 0x08]))
                self.assertEqual(m.memory.read(0, 16), pack([10, 12, 0xDEAD02, 0xDEAD03], 32))
                # vpcompressq [rax+16]{k3}, xmm1, k3=10: one qword stored
                m = machine(mod, xmm={1: pack([100, 101], 64)}, k={3: 2},
                            mem={16: (16, pack([0xDEAD, 0xBEEF], 64))})
                m.step(dec(mod, [0x62, 0xF2, 0xFD, 0x0B, 0x8B, 0x48, 0x02]))
                self.assertEqual(m.memory.read(16, 16), pack([101, 0xBEEF], 64))
                # SIB expand
                m = machine(mod, regs={1: 0, 8: 4}, mem={32: (16, pack(src, 32))})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x08, 0x89, 0x4C, 0x81, 0x04]))
                self.assertEqual(m.xmm[1], pack(src, 32))

if __name__ == "__main__":
    unittest.main()
