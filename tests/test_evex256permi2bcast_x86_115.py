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


def evexb(emap, pp, w, vvvv, opcode, reg, ll=2, ext=0):
    # Broadcast memory form: ModRM mod=00 rm=000 [rax], EVEX.b set.
    return [0x62, 0xF0 | ext << 2 | emap,
            w << 7 | (~vvvv & 15) << 3 | 4 | pp,
            ll << 5 | 0x18, opcode, reg << 3]


def vex(emap, pp, w, vvvv, opcode, dest, rm, ll=1, imm=None):
    raw = [0xC4, 0xE0 | emap, w << 7 | (~vvvv & 15) << 3 | ll << 2 | pp,
           opcode, 0xC0 | dest << 3 | rm]
    return raw + ([] if imm is None else [imm])


def vex_mem(emap, pp, w, vvvv, opcode, reg, ll=1, imm=None):
    raw = [0xC4, 0xE0 | emap, w << 7 | (~vvvv & 15) << 3 | ll << 2 | pp,
           opcode, reg << 3]
    return raw + ([] if imm is None else [imm])



def evex_sae(emap, pp, w, vvvv, opcode, dest, rm, mode, mask=0, z=0):
    # SAE form: EVEX.b set with a register source; LL field carries
    # the rounding mode (0 rn, 1 rd, 2 ru, 3 rz), verified vs clang.
    return [0x62, 0xF0 | emap, w << 7 | (~vvvv & 15) << 3 | 4 | pp,
            z << 7 | mode << 5 | 0x18 | mask, opcode, 0xC0 | dest << 3 | rm]


def evexb_mask(raw, mask, z=0):
    raw = list(raw)
    raw[3] = raw[3] | mask | (z << 7)
    return raw

class Evex256permi2bcastTests(unittest.TestCase):

    def test_vpermi2d_bcast_ymm(self):
        n = 32 // 4
        m = run(evexb(2, 1, 0, 2, 0x76, 1, ll=1), mem=lanes(4, 99), kregs=[0, 0],
                zmm={1: lanes(4, *([0] * (n // 2) + [n] * (n // 2))), 2: lanes(4, *[10 + i for i in range(n)])},
                ymm={1: lanes(4, *([0] * (n // 2) + [n] * (n // 2))), 2: lanes(4, *[10 + i for i in range(n)])},
                xmm1=(lanes(4, *([0] * (n // 2) + [n] * (n // 2)))) & ((1 << 128) - 1),
                xmm2=(lanes(4, *[10 + i for i in range(n)])) & ((1 << 128) - 1))
        got = m.zmm[1] if 1 == 2 else m.ymm[1] if 1 == 1 else m.xmm[1]
        self.assertEqual(got, lanes(4, *([10] * (n // 2) + [99] * (n // 2))))

    def test_vpermt2q_bcast_ymm(self):
        n = 32 // 8
        m = run(evexb(2, 1, 1, 2, 0x7E, 1, ll=1), mem=lanes(8, 77), kregs=[0, 0],
                zmm={1: lanes(8, *[50 + i for i in range(n)]), 2: lanes(8, *([0] * (n // 2) + [n] * (n // 2)))},
                ymm={1: lanes(8, *[50 + i for i in range(n)]), 2: lanes(8, *([0] * (n // 2) + [n] * (n // 2)))},
                xmm1=(lanes(8, *[50 + i for i in range(n)])) & ((1 << 128) - 1),
                xmm2=(lanes(8, *([0] * (n // 2) + [n] * (n // 2)))) & ((1 << 128) - 1))
        got = m.zmm[1] if 1 == 2 else m.ymm[1] if 1 == 1 else m.xmm[1]
        self.assertEqual(got, lanes(8, *([50] * (n // 2) + [77] * (n // 2))))

    def test_broadcast_qword_at_heap_end(self):
        n = 32 // 8
        machine = x86_115.Machine(None)
        end = HEAP + x86_115.HEAP_SIZE
        machine.regs[0] = end - 8
        machine.memory.write(end - 8, 8, 77)
        machine.kregs = [0, 0]
        machine.ymm = {1: lanes(8, *[50 + i for i in range(n)]),
                       2: lanes(8, *([0] * (n // 2) + [n] * (n // 2)))}
        machine.zmm = dict(machine.ymm)
        machine.xmm[1] = machine.ymm[1] & ((1 << 128) - 1)
        machine.xmm[2] = machine.ymm[2] & ((1 << 128) - 1)
        machine.step(x86_115.decode(window(evexb(2, 1, 1, 2, 0x7E, 1, ll=1)), 0))
        self.assertEqual(machine.ymm[1], lanes(8, *([50] * (n // 2) + [77] * (n // 2))))
