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



class Evex256pshiftimmTests(unittest.TestCase):
    def test_vpsllq_imm_ymm(self):
        # 66 0F 73 /6 ib: dest in vvvv (ymm1), source r/m (ymm2)
        raw = [0x62, 0xF1, (~1 & 15) << 3 | 4 | 1, 1 << 5 | 0x08, 0x73,
               0xC0 | 6 << 3 | 2, 3]
        m = run(raw, ymm={2: lanes(8, 1, 2, 3, 4)})
        self.assertEqual(m.ymm[1], lanes(8, 8, 16, 24, 32))

    def test_vpsrldq_imm_ymm(self):
        raw = [0x62, 0xF1, (~1 & 15) << 3 | 4 | 1, 1 << 5 | 0x08, 0x73,
               0xC0 | 3 << 3 | 2, 4]
        m = run(raw, ymm={2: lanes(1, *range(32))})
        out = [4 + i for i in range(12)] + [0] * 4 + [20 + i for i in range(12)] + [0] * 4
        self.assertEqual(m.ymm[1], lanes(1, *out))


if __name__ == "__main__":
    unittest.main()
