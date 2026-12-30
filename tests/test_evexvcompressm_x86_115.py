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
        machine.memory.write(HEAP, 16, mem)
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


# Encoding helpers, verified against gcc assembler output for the
# representative forms (see notes.md).
def evex(emap, pp, w, vvvv, opcode, dest, rm, imm=None, mask=0, z=0, ll=0):
    raw = [0x62, 0xF0 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           z << 7 | ll << 5 | 0x08 | mask, opcode, 0xC0 | dest << 3 | rm]
    return raw + ([] if imm is None else [imm])


def evex_mem(emap, pp, w, vvvv, opcode, dest, imm=None, mask=0, z=0, ll=0):
    raw = [0x62, 0xF0 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           z << 7 | ll << 5 | 0x08 | mask, opcode, dest << 3]
    return raw + ([] if imm is None else [imm])


def vex(vmap, pp, w, vvvv, opcode, dest, rm, imm=None):
    raw = [0xC4, 0xE0 | vmap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           opcode, 0xC0 | dest << 3 | rm]
    return raw + ([] if imm is None else [imm])


def vex_mem(vmap, pp, w, vvvv, opcode, dest, imm=None):
    raw = [0xC4, 0xE0 | vmap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
           opcode, dest << 3]
    return raw + ([] if imm is None else [imm])


def xop(xmap, pp, w, vvvv, opcode, reg, rm, imm32=None):
    raw = [0x8F, 0xE0 | xmap, w << 7 | (~vvvv & 15) << 3 | pp,
           opcode, 0xC0 | reg << 3 | rm]
    if imm32 is not None:
        raw += list(struct.pack("<I", imm32))
    return raw



class EvexvcompressmTests(unittest.TestCase):
    def test_vcompressps_masked_register(self):
        m = run(evex(2, 1, 0, 0, 0x8A, 1, 2, mask=1),
                xmm1=lanes(4, 1, 2, 3, 4), xmm2=lanes(4, 10, 20, 30, 40),
                kregs=[0, 0b1010, 0, 0, 0, 0, 0, 0])
        self.assertEqual(m.xmm[1], lanes(4, 20, 40, 3, 4))

    def test_vpcompressd_masked_store(self):
        m = run(evex_mem(2, 1, 0, 0, 0x8B, 1, mask=1),
                xmm1=lanes(4, 10, 20, 30, 40),
                mem=lanes(4, 1, 2, 3, 4),
                kregs=[0, 0b0101, 0, 0, 0, 0, 0, 0])
        self.assertEqual(m.memory.read(HEAP, 16), lanes(4, 10, 2, 20, 4))


if __name__ == "__main__":
    unittest.main()
