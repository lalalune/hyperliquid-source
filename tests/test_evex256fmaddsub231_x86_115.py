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


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])


# EVEX encoding helper (ll=1 is the 256-bit form), verified against
# gcc assembler output for the representative forms (see notes.md).
def evex(emap, pp, w, vvvv, opcode, dest, rm, imm=None, mask=0, z=0, ll=1):
    raw = [0x62, 0xF0 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           z << 7 | ll << 5 | 0x08 | mask, opcode, 0xC0 | dest << 3 | rm]
    return raw + ([] if imm is None else [imm])


def evex_mem(emap, pp, w, vvvv, opcode, dest, imm=None, mask=0, z=0, ll=1):
    raw = [0x62, 0xF0 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           z << 7 | ll << 5 | 0x08 | mask, opcode, dest << 3]
    return raw + ([] if imm is None else [imm])



class Evex256fmaddsub231Tests(unittest.TestCase):
    def test_fmaddsub_ps_ymm(self):
        m = run(evex(2, 1, 0, 2, 0xb6, 1, 3),
                ymm={1: singles(*([10] * 8)), 2: singles(*([1] * 8)),
                     3: singles(*([2] * 8))})
        # 132: 10*2 -/+ 1 ; 213: 10*1 -/+ 2 ; 231: 1*2 -/+ 10
        expected = {"evex256fmaddsub132": (19, 21), "evex256fmaddsub213": (8, 12),
                    "evex256fmaddsub231": (-8, 12)}["evex256fmaddsub231"]
        self.assertEqual(m.ymm[1], singles(*([expected[0], expected[1]] * 4)))

    def test_fmsubadd_pd_ymm(self):
        m = run(evex(2, 1, 1, 2, 0xb7, 1, 3),
                ymm={1: doubles(10, 10, 10, 10), 2: doubles(1, 1, 1, 1),
                     3: doubles(2, 2, 2, 2)})
        expected = {"evex256fmaddsub132": (21, 19), "evex256fmaddsub213": (12, 8),
                    "evex256fmaddsub231": (12, -8)}["evex256fmaddsub231"]
        self.assertEqual(m.ymm[1], doubles(expected[0], expected[1],
                                           expected[0], expected[1]))


if __name__ == "__main__":
    unittest.main()
