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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0, 4609434218613702656, 4612811918334230528, 13836183955189006336, 4636779512601142886, 13860137475707083162, 4841369599423283200, 14114281232179134464]
SRC2 = [0, 4609434218613702656, 4612811918334230528, 13836183955189006336, 4636779512601142886, 13860137475707083162, 4841369599423283200, 14114281232179134464]
OLD = [13835058055282163712, 13835058055282163713, 13835058055282163714, 13835058055282163715, 13835058055282163716, 13835058055282163717, 13835058055282163718, 13835058055282163719]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            val = struct.unpack("<d", struct.pack("<Q", s1[lane] & ((1 << 64) - 1)))[0]
            if val != val or val in (float("inf"), float("-inf")):
                out.append(1 << 63)
            else:
                r = round(val)
                out.append(r & ((1 << 64) - 1) if -(1 << 63) <= r < (1 << 63) else 1 << 63)
        elif z:
            out.append(0)
        else:
            out.append(old[lane] & ((1 << 64) - 1))
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 253, 74, 123, 209], 2, ('x', 17), 2, 6), ([98, 177, 253, 202, 123, 209], 2, ('x', 17), 10, 6), ([98, 17, 253, 207, 123, 255], 15, ('x', 31), 15, 6), ([98, 177, 253, 73, 123, 192], 0, ('x', 16), 1, 6), ([98, 49, 253, 75, 123, 204], 9, ('x', 20), 3, 6), ([98, 17, 253, 205, 123, 197], 8, ('x', 29), 13, 6), ([98, 177, 253, 78, 123, 251], 7, ('x', 19), 6, 6), ([98, 177, 253, 76, 123, 221], 3, ('x', 21), 4, 6), ([98, 49, 253, 74, 123, 230], 12, ('x', 22), 2, 6), ([98, 177, 253, 73, 123, 201], 1, ('x', 17), 1, 6), ([98, 145, 253, 73, 123, 232], 5, ('x', 24), 1, 6), ([98, 49, 253, 79, 123, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtpd2qq", ("x", a), b, 8, cc, size))
                base = [98, 177, 253, 74, 123, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 125), (2, 252), (2, 254), (2, 255), (2, 245), (2, 249), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 122), (4, 124), (4, 230), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 253, 74, 123, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 253, 202, 123, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 253, 207, 123, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 255, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 253, 73, 123, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 253, 75, 123, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 253, 205, 123, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 253, 74, 123, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0, 2, 2, (1 << 64) - 2, 101, (1 << 64) - 100, 4503599627370496, 1 << 63])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 255, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 253, 74, 123, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 253, 202, 123, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 253, 74, 123, 209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 1 << 63)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
            bad_src = [9221120237041090560, 9218868437227405312, 18442240474082181120, 4890909195324358656, 4890909195324358655, 4602678819172646912, 13826050856027422720, 4615063718147915776]
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(bad_src)})
            m.step(dec(mod, [98, 177, 253, 74, 123, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [1 << 63, 1 << 63, 1 << 63, 1 << 63, 9223372036854774784, 0, 0, 4])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(bad_src)})
            m.step(dec(mod, [98, 177, 253, 74, 123, 209])); self.assertEqual(m.zmm[2], pack(OLD))
if __name__ == "__main__": unittest.main()
