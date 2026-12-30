import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

HEAP = 0x600000000


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None, mem=None,
        kregs=None, ymm=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 32, mem)
    if kregs is not None:
        machine.kregs = list(kregs)
    if ymm is not None:
        machine.ymm = dict(ymm)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def f16(value):
    return struct.unpack("<H", struct.pack("<e", value))[0]


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])


def halves(*values):
    return lanes(2, *[f16(v) for v in values])


# EVEX encoding helper, verified against gcc assembler output for the
# representative forms (see notes.md). ll: 0=128-bit, 1=256-bit;
# ext: payload bits 3:2 (1 = FP16 extension); mask: opmask aaa.
def evex(emap, pp, w, vvvv, opcode, dest, rm, imm=None, mask=0, ll=0, ext=0):
    raw = [0x62, 0xF0 | ext << 2 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           ll << 5 | 0x08 | mask, opcode, 0xC0 | dest << 3 | rm]
    return raw + ([] if imm is None else [imm])


# VSIB gather/scatter: dest/source in ModRM.reg, vector index in the
# SIB index field, general-register base (rax) in the SIB base field.
def vsib(pp, w, opcode, reg, index, scale_bits, mask=1, ll=0):
    return [0x62, 0xF2, w << 7 | 0x7C | pp, ll << 5 | 0x08 | mask,
            opcode, reg << 3 | 4, scale_bits << 6 | index << 3]



class EvexscatterintTests(unittest.TestCase):
    def test_pscatterdd_masked_lane_not_stored(self):
        m = run(vsib(1, 0, 0xA0, 1, 2, 2), xmm1=lanes(4, 100, 200, 300, 400),
                xmm2=lanes(4, 1, 3, 0, 2), mem=lanes(4, 1, 2, 3, 4, 0, 0, 0, 0),
                kregs=[0, 0b0111, 0, 0, 0, 0, 0, 0])
        self.assertEqual(m.memory.read(HEAP, 16), lanes(4, 300, 100, 3, 200))
        self.assertEqual(m.kregs[1], 0)

    def test_pscatterdq(self):
        m = run(vsib(1, 1, 0xA0, 1, 2, 3), xmm1=lanes(8, 111, 222),
                xmm2=lanes(4, 1, 0, 0, 0), mem=lanes(8, 9, 9, 0, 0),
                kregs=[0, 0b11, 0, 0, 0, 0, 0, 0])
        self.assertEqual(m.memory.read(HEAP, 16), lanes(8, 222, 111))
        self.assertEqual(m.kregs[1], 0)


if __name__ == "__main__":
    unittest.main()
