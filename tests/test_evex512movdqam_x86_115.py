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


def f16(value):
    return struct.unpack("<H", struct.pack("<e", value))[0]


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])


def halves(*values):
    return lanes(2, *[f16(v) for v in values])


# EVEX encoding helper, verified against gcc assembler output for the
# representative forms (see notes.md). ll: 0=128, 1=256, 2=512-bit;
# mask: opmask aaa; ext: payload extension selector (1 = FP16).
def evex(emap, pp, w, vvvv, opcode, dest, rm, imm=None, mask=0, ll=2,
         ext=0, z=0):
    raw = [0x62, 0xF0 | ext << 2 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           z << 7 | ll << 5 | 0x08 | mask, opcode, 0xC0 | dest << 3 | rm]
    return raw + ([] if imm is None else [imm])


def evex_mem(emap, pp, w, vvvv, opcode, reg, imm=None, mask=0, ll=2,
             ext=0, z=0):
    # ModRM mod=00, rm=000: [rax].
    raw = [0x62, 0xF0 | ext << 2 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           z << 7 | ll << 5 | 0x08 | mask, opcode, reg << 3]
    return raw + ([] if imm is None else [imm])


class Evex512movdqamTests(unittest.TestCase):
    def test_vmovdqa32_masked_zmm(self):
        m = run(evex(1, 1, 0, 0, 0x6F, 1, 2, mask=1),
                kregs=[0, 0xAAAA], zmm={1: lanes(4, *([9] * 16)),
                                         2: lanes(4, *range(16))})
        self.assertEqual(m.zmm[1], lanes(4, *[9 if i % 2 == 0 else i
                                              for i in range(16)]))

    def test_vmovdqu8_masked_zeroing_zmm(self):
        m = run(evex(1, 3, 0, 0, 0x6F, 1, 2, mask=1, z=1),
                kregs=[0, 0x0F0F0F0F0F0F0F0F],
                zmm={1: (1 << 512) - 1, 2: lanes(1, *range(64))})
        self.assertEqual(m.zmm[1], lanes(1, *[i if i % 8 < 4 else 0
                                              for i in range(64)]))
