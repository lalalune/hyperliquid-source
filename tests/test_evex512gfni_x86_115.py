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
        kregs=None, ymm=None, zmm=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 64, mem)
    if kregs is not None:
        machine.kregs = list(kregs)
    if ymm is not None:
        machine.ymm = dict(ymm)
    if zmm is not None:
        machine.zmm = dict(zmm)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])


# EVEX encoding helper, verified against gcc assembler output for the
# representative forms (see notes.md). ll: 2=512-bit (zmm);
# mask: opmask aaa.
def evex(emap, pp, w, vvvv, opcode, dest, rm, imm=None, mask=0, ll=2):
    raw = [0x62, 0xF0 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           ll << 5 | 0x08 | mask, opcode, 0xC0 | dest << 3 | rm]
    return raw + ([] if imm is None else [imm])


# VSIB gather/scatter: dest/source in ModRM.reg, vector index in the
# SIB index field, general-register base (rax) in the SIB base field.
def vsib(pp, w, opcode, reg, index, scale_bits, mask=1, ll=2):
    return [0x62, 0xF2, w << 7 | 0x7C | pp, ll << 5 | 0x08 | mask,
            opcode, reg << 3 | 4, scale_bits << 6 | index << 3]


class Evex512gfniTests(unittest.TestCase):
    def test_vgf2p8mulb(self):
        m = run(evex(2, 1, 0, 2, 0xCF, 1, 3),
                zmm={2: lanes(1, *([0x57] * 64)),
                     3: lanes(1, *([0x83] * 64))})
        self.assertEqual(m.zmm[1], lanes(1, *([0xC1] * 64)))

    def test_vgf2p8affineqb_identity(self):
        matrix = lanes(1, 1, 2, 4, 8, 16, 32, 64, 128)
        m = run(evex(3, 1, 1, 2, 0xCE, 1, 3, imm=0x5A),
                zmm={2: lanes(1, *range(64)),
                     3: lanes(8, *([matrix] * 8))})
        self.assertEqual(m.zmm[1],
                         lanes(1, *[i ^ 0x5A for i in range(64)]))
