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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [0, 1, 32767, 32768, 65535, 12345, 40000, 2, 100, 0, 65535, 32768, 5, 1000, 4660, 255, 256, 65280, 32767, 1, 0, 42, 10000, 60000, 3, 7, 11, 13, 17, 19, 23, 29]
SRC2 = [1, 1, 1, 1, 1, 54321, 40001, 65535, 200, 0, 65535, 32767, 10, 999, 4660, 1, 255, 65281, 65535, 32768, 32768, 42, 1, 60001, 4, 7, 22, 13, 34, 19, 46, 29]
SRC1B = [65535, 0, 123, 456, 789, 1011, 1213, 1415, 1617, 1819, 2021, 2223, 2425, 2627, 2829, 3031, 3233, 3435, 3637, 3839, 4041, 4243, 4445, 4647, 4849, 5051, 5253, 5455, 5657, 5859, 6061, 6263]
OLD = [50000, 50137, 50274, 50411, 50548, 50685, 50822, 50959, 51096, 51233, 51370, 51507, 51644, 51781, 51918, 52055, 52192, 52329, 52466, 52603, 52740, 52877, 53014, 53151, 53288, 53425, 53562, 53699, 53836, 53973, 54110, 54247]
def model(s1, s2, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append((s1[i] - s2[i]) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,101,74,249,209],2,("x",17),50),([98,177,101,202,249,209],2,("x",17),58),([98,17,125,207,249,255],15,("x",31),15),([98,177,5,73,249,192],0,("x",16),241),([98,49,85,75,249,204],9,("x",20),83),([98,17,13,205,249,197],8,("x",29),237),([98,177,117,78,249,251],7,("x",19),22),([98,177,45,76,249,221],3,("x",21),164),([98,49,77,74,249,230],12,("x",22),98),([98,177,109,73,249,201],1,("x",17),33),([98,145,61,73,249,232],5,("x",24),129),([98,49,69,79,249,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubw", ("x", a), b, 32, cc, 6))
                base = [98,177,101,74,249,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,179),(1,176),(1,185),(1,181),(2,229),(2,97),(2,100),(2,102),(2,103),(3,42),(3,10),(3,106),(3,90),(3,66),(3,72),(4,0),(4,248),(4,255),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0xF0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,177,101,74,249,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,177,101,202,249,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(SRC1B), 31: pack(SRC2)})
                m.step(dec(mod, [98,17,125,207,249,255])); self.assertEqual(m.zmm[15], model(SRC1B, SRC2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,177,5,73,249,192])); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(SRC1B), 20: pack(SRC2)})
                m.step(dec(mod, [98,49,85,75,249,204])); self.assertEqual(m.zmm[9], model(SRC1B, SRC2, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98,17,13,205,249,197])); self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(SRC2)})
                m.step(dec(mod, [98,177,101,74,249,217])); self.assertEqual(m.zmm[3], model(OLD, SRC2, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,101,74,249,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65535, 0, 32766, 32767, 65534, 23560, 65535, 3, 65436, 0, 0, 1, 65531, 1, 0, 254, 1, 65535, 32768, 32769, 32768, 0, 9999, 65535, 65535, 0, 65525, 0, 65519, 0, 65513, 0])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(SRC1B), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,101,74,249,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65534, 65535, 122, 455, 788, 12226, 26748, 1416, 1417, 1819, 2022, 34992, 2415, 1628, 63705, 3030, 2978, 3690, 3638, 36607, 36809, 4201, 4444, 10182, 4845, 5044, 5231, 5442, 5623, 5840, 6015, 6234])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,101,74,249,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,101,202,249,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,101,74,249,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 0)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
