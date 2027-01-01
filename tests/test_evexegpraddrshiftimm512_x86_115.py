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


def run_apx(raw, regs=None, flags=None, mem=None):
    machine = x86_115.Machine(None)
    machine.regs = list(machine.regs) + [0] * 16
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 64, mem)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def run_apx_xmm(raw, regs=None, xmm=None, mem=None, flags=None):
    machine = x86_115.Machine(None)
    machine.regs = list(machine.regs) + [0] * 16
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 64, mem)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def run_egpr(raw, regs=None, xmm=None, mem=None, kregs=None, ymm=None,
             zmm=None, flags=None):
    machine = x86_115.Machine(None)
    machine.regs = list(machine.regs) + [0] * 16
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 64, mem)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    if kregs is not None:
        machine.kregs = list(kregs)
    if ymm is not None:
        machine.ymm = dict(ymm)
    if zmm is not None:
        machine.zmm = dict(zmm)
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    machine.step(x86_115.decode(window(raw), 0))
    return machine

class Evexegpraddrshiftimm512Tests(unittest.TestCase):

    def test_vpsrlw_egpr_addr(self):
        m = run_egpr([98, 249, 117, 72, 113, 16, 2], regs={16: HEAP}, mem=84)
        self.assertEqual(m.xmm[1] & 0xFFFF, 21)

    def test_vpsllw_egpr_addr(self):
        m = run_egpr([98, 249, 117, 72, 113, 48, 3], regs={16: HEAP}, mem=21)
        self.assertEqual(m.xmm[1] & 0xFFFF, 168)

    def test_invalid_regfield_rejected(self):
        # Only /2 (VPSRL), /4 (VPSRA) and /6 (VPSLL) exist for
        # 66 0F 71/72/73; the other extensions must not step as VPSLL.
        for reg in (0, 1, 3, 5, 7):
            with self.assertRaises(x86_115.EvidenceError):
                run_egpr([98, 249, 117, 72, 113, reg << 3, 2],
                         regs={16: HEAP}, mem=84)

    def test_w_must_match_opcode(self):
        # W=1 only for the Q forms (0F 73); 0F 71/72 require W=0.
        for raw in ([98, 249, 117 | 128, 72, 113, 16, 2],
                    [98, 249, 117 | 128, 72, 114, 16, 2],
                    [98, 249, 117, 72, 115, 16, 2]):
            with self.assertRaises(x86_115.EvidenceError):
                run_egpr(raw, regs={16: HEAP}, mem=84)
        m = run_egpr([98, 249, 117 | 128, 72, 115, 16, 2],
                     regs={16: HEAP}, mem=84)
        self.assertEqual(m.xmm[1] & 0xFFFF, 21)

    def test_r4_extension_rejected(self):
        # Clearing EVEX p0 bit 4 must not extend the opcode-extension
        # field (/2 must not become regfield 18 and step as VPSLL).
        with self.assertRaises(x86_115.EvidenceError):
            run_egpr([98, 233, 117, 72, 113, 16, 2],
                     regs={16: HEAP}, mem=84)
