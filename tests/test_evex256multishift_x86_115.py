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



class Evex256multishiftTests(unittest.TestCase):
    def test_multishiftqb_ymm_byte_shifts(self):
        m = run(evex(2, 1, 1, 2, 0x83, 1, 3, ll=1),
                ymm={2: lanes(1, 0, 8, 16, 24, 32, 40, 48, 56,
                              56, 48, 40, 32, 24, 16, 8, 0,
                              0, 8, 16, 24, 32, 40, 48, 56,
                              56, 48, 40, 32, 24, 16, 8, 0),
                     3: lanes(8, 0x0807060504030201, 0x1817161514131211,
                              0x2827262524232221, 0x3837363534333231)})
        self.assertEqual(m.ymm[1], lanes(
            1, 1, 2, 3, 4, 5, 6, 7, 8, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13,
            0x12, 0x11, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
            0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31))

    def test_multishiftqb_ymm_unaligned_shift(self):
        m = run(evex(2, 1, 1, 2, 0x83, 1, 3, ll=1),
                ymm={2: lanes(1, *([4] * 32)),
                     3: lanes(8, 0xFF, 0, 0, 0)})
        self.assertEqual(m.ymm[1] & 0xFF, 0x0F)


if __name__ == "__main__":
    unittest.main()
