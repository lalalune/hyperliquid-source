"""ADC/SBB (10-13/18-1b, group-1 /2 /3) in the re015 chain/spot-mark codecs
and the re010 action-variant-bytes interpreter.

All three modelled ADD/SUB but rejected every ADC/SBB encoding, so a
multiword add/subtract chain through the carry flag could not be
interpreted at all.  These tests drive the real tool modules with a fake
image whose read() serves the instruction bytes under test.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.code, self.base = code, base

    def read(self, va, n):
        off = va - self.base
        return (self.code[off:off + n] + b'\xcc' * n)[:n]


RE015 = ('re015_chain_codec_115', 're015_spot_mark_codec_115')


def run_re015(mod, code, regs=None, cf=False):
    img = FakeImage(code + b'\xc3')
    m = mod.Machine(img, {})
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.cf = cf
    m.run(0x1000)
    return m


def run_variant(mod, code, regs=None, cf=0):
    img = FakeImage(code)
    m = mod.Machine(img, ('t', 0x1000, 'A', 0, 0), 0x1000 + len(code), {}, [])
    m.inp, m.out, m.heap = b'', bytearray(32), bytearray()
    m.stack = bytearray(0x200)
    m.r = [0] * 16
    m.x = [bytes(16)] * 16
    m.r[4] = mod.STACK_TOP - 8
    m.flags = dict(z=0, c=cf, s=0, o=0, p=0)
    m.calls, m.trace, m.err_text, m.freed = [], [], None, []
    m.unwind, m.unwinding = False, False
    for r, v in (regs or {}).items():
        m.r[r] = v
    pc = 0x1000
    while pc < 0x1000 + len(code):
        ins = mod.decode(img, pc)
        m.step(ins, pc + ins.size)
        pc += ins.size
    return m


class AdcSbbRe015(unittest.TestCase):
    def test_qword_reg_forms_carry_in_and_out(self):
        for name in RE015:
            mod = load(name)
            # adc rax, rbx  (48 13 c3); rax=2^64-1, rbx=0, cf=1 -> 0, cf=1, zf=1
            m = run_re015(mod, bytes.fromhex('4813c3'), {0: (1 << 64) - 1, 3: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, True, True), name)
            # sbb rbx, rax  (48 19 c3); rbx=0, rax=0, cf=1 -> 2^64-1, cf=1
            m = run_re015(mod, bytes.fromhex('4819c3'), {0: 0, 3: 0}, cf=True)
            self.assertEqual((m.regs[3], m.cf, m.zf), ((1 << 64) - 1, True, False), name)
            # adc rbx, rax to_rm direction (48 11 c3), no carry in
            m = run_re015(mod, bytes.fromhex('4811c3'), {0: 5, 3: 7}, cf=False)
            self.assertEqual((m.regs[3], m.cf), (12, False), name)

    def test_byte_forms_preserve_upper_and_refuse_high_byte(self):
        for name in RE015:
            mod = load(name)
            # adc al, bl (12 c3): al=0xff, bl=0, cf=1 -> al=0, cf=1, upper kept
            m = run_re015(mod, bytes.fromhex('12c3'), {0: 0x1234_00ff, 3: 0x9900}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0x1234_0000, True, True), name)
            # sbb al, bl (1a c3): al=0, bl=0xff, cf=1 -> al=0, cf=1
            m = run_re015(mod, bytes.fromhex('1ac3'), {0: 0x5600, 3: 0xff}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x5600, True), name)
            # adc ah, al (12 e0) without REX is a legacy high-byte register
            with self.assertRaises(mod.Reject, msg=name):
                run_re015(mod, bytes.fromhex('12e0'))

    def test_group1_imm_forms(self):
        for name in RE015:
            mod = load(name)
            # adc rax, -1 (48 83 d0 ff) with cf=1: rax=5 -> 5, cf=1
            m = run_re015(mod, bytes.fromhex('4883d0ff'), {0: 5}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (5, True), name)
            # sbb rax, 1 (48 83 d8 01) with cf=1: rax=2 -> 0, cf=0, zf=1
            m = run_re015(mod, bytes.fromhex('4883d801'), {0: 2}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, False, True), name)
            # adc eax, imm32 (81 d0 ff ff ff 7f) cf=1: eax=0 -> 0x80000000, cf=0
            m = run_re015(mod, bytes.fromhex('81d0ffffff7f'), {0: 0xffff_ffff_0000_0000}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x8000_0000, False), name)
            # adc al, imm8 (80 d0 01) cf=1: al=0xfe -> 0, cf=1, upper kept
            m = run_re015(mod, bytes.fromhex('80d001'), {0: 0x77fe}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0x7700, True), name)
            # sbb byte [rbx], 0 (80 1b 00) cf=1 through memory
            img = FakeImage(bytes.fromhex('801b00c3'))
            m = mod.Machine(img, {})
            m.regs[3] = 0x1000_0000
            m.store(0x1000_0000, 0, 1)
            m.cf = True
            m.run(0x1000)
            self.assertEqual((m.load(0x1000_0000, 1), m.cf), (0xff, True), name)


class AdcSbbVariantBytes(unittest.TestCase):
    def setUp(self):
        self.mod = load('re010_action_variant_bytes_115')

    def test_qword_and_byte_reg_forms(self):
        m = run_variant(self.mod, bytes.fromhex('4813c3'), {0: (1 << 64) - 1, 3: 0}, cf=1)
        self.assertEqual((m.r[0], m.flags['c'], m.flags['z']), (0, 1, 1))
        # sbb al, bl: 0 - 0xff - 1 = 0, cf=1, OF clear (0-(-1)-1)
        m = run_variant(self.mod, bytes.fromhex('1ac3'), {0: 0x5600, 3: 0xff}, cf=1)
        self.assertEqual((m.r[0], m.flags['c'], m.flags['o']), (0x5600, 1, 0))
        # adc al, bl: 0x7f + 0 + 1 = 0x80, OF set, cf clear
        m = run_variant(self.mod, bytes.fromhex('12c3'), {0: 0x7f, 3: 0}, cf=1)
        self.assertEqual((m.r[0], m.flags['c'], m.flags['o'], m.flags['s']), (0x80, 0, 1, 1))
        # adc al, bl: 0x80 + 0x7f + 1 = 0, OF clear (-128+127+1)
        m = run_variant(self.mod, bytes.fromhex('12c3'), {0: 0x80, 3: 0x7f}, cf=1)
        self.assertEqual((m.r[0], m.flags['c'], m.flags['o'], m.flags['z']), (0, 1, 0, 1))
        with self.assertRaises(self.mod.Fault):
            run_variant(self.mod, bytes.fromhex('12e0'))

    def test_group1_and_rex_r(self):
        # sbb rax, -1 (48 83 d8 ff) cf=1: rax=0 -> 0, borrow out cf=1
        m = run_variant(self.mod, bytes.fromhex('4883d8ff'), {0: 0}, cf=1)
        self.assertEqual((m.r[0], m.flags['c'], m.flags['z']), (0, 1, 1))
        # adc r8, rax (4c 13 c0) cf=1
        m = run_variant(self.mod, bytes.fromhex('4c13c0'), {0: 1, 8: 2}, cf=1)
        self.assertEqual((m.r[8], m.flags['c']), (4, 0))
        # adc al, imm8 (80 d0 01) cf=1: al=0xfe -> 0 cf=1
        m = run_variant(self.mod, bytes.fromhex('80d001'), {0: 0x77fe}, cf=1)
        self.assertEqual((m.r[0], m.flags['c']), (0x7700, 1))


if __name__ == '__main__':
    unittest.main()
