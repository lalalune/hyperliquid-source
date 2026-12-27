"""ADC/SBB (10-13/18-1b, group-1 /2 /3, accumulator 14/15/1c/1d) in the
action-wire vote-weight writer, hip3 disabled-state codec, re009 indexed
artifact content and re015 abstraction-kind codec interpreters.

All four modelled ADD/SUB but rejected every ADC/SBB encoding, so a
multiword add/subtract chain through the carry flag could not be
interpreted at all.  These tests drive the real tool modules with a fake
image whose read() serves the instruction bytes under test.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ('action_wire_vote_weight_writer_115', 'hip3_disabled_state_codec_115',
         're009_indexed_artifact_content_115', 're015_abstraction_kind_codec_115')


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.code, self.base, self.cache = code, base, {}

    def read(self, va, n):
        off = va - self.base
        return (self.code[off:off + n] + b'\xcc' * n)[:n]


def fake_image(mod, code):
    """A FakeImage that is also the module's own Image, the only type some of them accept."""
    return type('FakeImage', (FakeImage, getattr(mod, 'Image', object)), {})(code)


def run(mod, code, regs=None, cf=False):
    m = mod.Machine(fake_image(mod, code + b'\xc3'), {})
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.cf = cf
    m.run(0x1000)
    return m


class AdcSbb(unittest.TestCase):
    def test_qword_reg_forms_carry_in_and_out(self):
        for name in TOOLS:
            mod = load(name)
            # adc rax, rbx (48 13 c3); rax=2^64-1, rbx=0, cf=1 -> 0, cf=1, zf=1
            m = run(mod, bytes.fromhex('4813c3'), {0: (1 << 64) - 1, 3: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, True, True), name)
            # sbb rbx, rax (48 19 c3); rbx=0, rax=0, cf=1 -> 2^64-1, cf=1
            m = run(mod, bytes.fromhex('4819c3'), {0: 0, 3: 0}, cf=True)
            self.assertEqual((m.regs[3], m.cf, m.zf), ((1 << 64) - 1, True, False), name)
            # adc rbx, rax to_rm direction (48 11 c3), no carry in
            m = run(mod, bytes.fromhex('4811c3'), {0: 5, 3: 7}, cf=False)
            self.assertEqual((m.regs[3], m.cf), (12, False), name)
            # sbb rax, rbx to_reg (48 1b c3); rax=5, rbx=5, cf=1 -> -1, cf=1
            m = run(mod, bytes.fromhex('481bc3'), {0: 5, 3: 5}, cf=True)
            self.assertEqual((m.regs[0], m.cf), ((1 << 64) - 1, True), name)

    def test_byte_forms_preserve_upper_and_refuse_high_byte(self):
        for name in TOOLS:
            mod = load(name)
            # adc al, bl (12 c3): al=0xff, bl=0, cf=1 -> al=0, cf=1, upper kept
            m = run(mod, bytes.fromhex('12c3'), {0: 0x1234_00ff, 3: 0x9900}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0x1234_0000, True, True), name)
            # sbb al, bl (1a c3): al=0, bl=0xff, cf=1 -> al=0, cf=1
            m = run(mod, bytes.fromhex('1ac3'), {0: 0x5600, 3: 0xff}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x5600, True), name)
            # adc ah, al (12 e0) without REX is a legacy high-byte register
            with self.assertRaises(mod.Reject, msg=name):
                run(mod, bytes.fromhex('12e0'))

    def test_group1_and_accumulator_imm_forms(self):
        for name in TOOLS:
            mod = load(name)
            # adc rax, -1 (48 83 d0 ff) with cf=1: rax=5 -> 5, cf=1
            m = run(mod, bytes.fromhex('4883d0ff'), {0: 5}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (5, True), name)
            # sbb rax, 1 (48 83 d8 01) with cf=1: rax=2 -> 0, cf=0, zf=1
            m = run(mod, bytes.fromhex('4883d801'), {0: 2}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, False, True), name)
            # adc eax, imm32 (81 d0 ff ff ff 7f) cf=1: eax=0 -> 0x80000000, cf=0
            m = run(mod, bytes.fromhex('81d0ffffff7f'), {0: 0xffff_ffff_0000_0000}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x8000_0000, False), name)
            # adc al, imm8 (80 d0 01) cf=1: al=0xfe -> 0, cf=1, upper kept
            m = run(mod, bytes.fromhex('80d001'), {0: 0x77fe}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x7700, True), name)
            # adc al, imm8 accumulator (14 01) cf=1: al=0xfe -> 0, cf=1
            m = run(mod, bytes.fromhex('1401'), {0: 0x77fe}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x7700, True), name)
            # sbb eax, imm32 accumulator (1d 01 00 00 00) cf=1: eax=2 -> 0, zf=1
            m = run(mod, bytes.fromhex('1d01000000'), {0: 0xffff_ffff_0000_0002}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, False, True), name)
            # adc rax, imm32 accumulator (48 15 ff ff ff 7f) cf=1: rax=0 -> 0x80000000
            m = run(mod, bytes.fromhex('4815ffffff7f'), {0: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x8000_0000, False), name)

    def test_overflow_edge_where_modelled(self):
        for name in TOOLS:
            mod = load(name)
            if not hasattr(mod.Machine(fake_image(mod, b'\xc3'), {}), 'of'):
                continue  # re015 keeps only ZF/CF, like its ADD/SUB
            # adc al, 0 (80 d0 00) cf=1: al=0x7f -> 0x80, of=1, cf=0
            m = run(mod, bytes.fromhex('80d000'), {0: 0x7f}, cf=True)
            self.assertEqual((m.regs[0] & 0xff, m.cf, m.of), (0x80, False, True), name)
            # sbb al, 0 (80 d8 00) cf=1: al=0x80 -> 0x7f, of=1, cf=0
            m = run(mod, bytes.fromhex('80d800'), {0: 0x80}, cf=True)
            self.assertEqual((m.regs[0] & 0xff, m.cf, m.of), (0x7f, False, True), name)


if __name__ == '__main__':
    unittest.main()
