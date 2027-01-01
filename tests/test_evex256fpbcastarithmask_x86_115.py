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


def masked_lanes(result, old, size, n):
    m = (1 << (8 * size)) - 1
    return sum((((result >> (8 * size * i)) & m) if i % 2 == 0
                else ((old >> (8 * size * i)) & m)) << (8 * size * i)
               for i in range(n))


def zeroed_lanes(result, size, n):
    return result & ((1 << (8 * size)) - 1)

class Evex256fpbcastarithmaskTests(unittest.TestCase):

    def test_vaddps_bcastmask_ymm(self):
        n = 32 // 4
        m = run(evexb_mask(evexb(1, 0, 0, 2, 0x58, 1, ll=1), 1), mem=singles(10.0), kregs=[0, sum(1 << i for i in range(0, n, 2))],
                zmm={1: singles(*([9.0] * n)), 2: singles(*([1.0] * n))},
                ymm={1: singles(*([9.0] * n)), 2: singles(*([1.0] * n))},
                xmm1=(singles(*([9.0] * n))) & ((1 << 128) - 1),
                xmm2=(singles(*([1.0] * n))) & ((1 << 128) - 1))
        got = m.zmm[1] if 1 == 2 else m.ymm[1] if 1 == 1 else m.xmm[1]
        self.assertEqual(got, masked_lanes(singles(*([11.0] * n)), singles(*([9.0] * n)), 4, n))

    def test_vsubpd_bcastmaskzero_ymm(self):
        n = 32 // 8
        m = run(evexb_mask(evexb(1, 1, 1, 2, 0x5C, 1, ll=1), 1, z=1), mem=doubles(0.5), kregs=[0, 1],
                zmm={1: 0, 2: doubles(*([2.0] * n))},
                ymm={1: 0, 2: doubles(*([2.0] * n))},
                xmm1=(0) & ((1 << 128) - 1),
                xmm2=(doubles(*([2.0] * n))) & ((1 << 128) - 1))
        got = m.zmm[1] if 1 == 2 else m.ymm[1] if 1 == 1 else m.xmm[1]
        self.assertEqual(got, zeroed_lanes(doubles(*([1.5] * n)), 8, n))

    def test_broadcast_ps_at_heap_end(self):
        n = 32 // 4
        machine = x86_115.Machine(None)
        end = HEAP + x86_115.HEAP_SIZE
        machine.regs[0] = end - 4
        machine.memory.write(end - 4, 4, f32(10.0))
        machine.kregs = [0, (1 << n) - 1]
        machine.ymm = {1: 0, 2: singles(*([1.0] * n))}
        raw = evexb_mask(evexb(1, 0, 0, 2, 0x58, 1, ll=1), 1)
        machine.step(x86_115.decode(window(raw), 0))
        self.assertEqual(machine.ymm[1], singles(*([11.0] * n)))

    def test_vminps_nan_broadcast_returns_second_operand(self):
        n = 32 // 4
        m = run(evexb_mask(evexb(1, 0, 0, 2, 0x5D, 1, ll=1), 1),
                mem=lanes(4, 0x7FC00000), kregs=[0, (1 << n) - 1],
                ymm={1: 0, 2: singles(*([1.0] * n))})
        for i in range(n):
            bits = (m.ymm[1] >> (32 * i)) & 0xFFFFFFFF
            self.assertEqual(bits & 0x7F800000, 0x7F800000)
            self.assertNotEqual(bits & 0x007FFFFF, 0)

    def test_vminps_signed_zero_broadcast_wins(self):
        n = 32 // 4
        m = run(evexb_mask(evexb(1, 0, 0, 2, 0x5D, 1, ll=1), 1),
                mem=lanes(4, 0x80000000), kregs=[0, (1 << n) - 1],
                ymm={1: 0, 2: singles(*([0.0] * n))})
        self.assertEqual(m.ymm[1], lanes(4, *([0x80000000] * n)))

    def test_vdivps_neg_inf_over_pos_zero(self):
        n = 32 // 4
        m = run(evexb_mask(evexb(1, 0, 0, 2, 0x5E, 1, ll=1), 1),
                mem=singles(0.0), kregs=[0, (1 << n) - 1],
                ymm={1: 0, 2: singles(*([float("-inf")] * n))})
        self.assertEqual(m.ymm[1], singles(*([float("-inf")] * n)))

    def test_vaddps_overflow_yields_inf(self):
        n = 32 // 4
        m = run(evexb_mask(evexb(1, 0, 0, 2, 0x58, 1, ll=1), 1),
                mem=singles(3.0e38), kregs=[0, (1 << n) - 1],
                ymm={1: 0, 2: singles(*([3.0e38] * n))})
        self.assertEqual(m.ymm[1], singles(*([float("inf")] * n)))
