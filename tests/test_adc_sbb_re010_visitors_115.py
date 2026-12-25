"""ADC/SBB in the four re010 visitor/dispatch interpreters.

Each decoder explicitly refused register/group-1 ADC/SBB ("carry ALU")
while the accumulator forms (14/15/1c/1d) decoded but had no executor
semantics ("no semantics for adc"), so no multiword carry chain could be
interpreted.  These tests drive the real tool modules with a fake image.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ('re010_content_map_seq_visitors_115', 're010_action_msgpack_struct_any_115',
         're010_tag_or_content_key_115', 're010_variant_payload_dispatch_115')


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


def run(mod, code, regs=None, cf=0):
    img = FakeImage(code)
    m = mod.Machine.__new__(mod.Machine)
    m.img = img
    m.out, m.stack, m.heap = bytearray(64), bytearray(0x200), []
    if hasattr(mod, 'IN_BASE'):
        m.inp = b''
    m.r = [0] * 16
    m.x = [bytes(16)] * 16
    m.r[4] = mod.STACK_TOP - 8
    m.flags = dict(z=0, c=cf, s=0, o=0, p=0)
    m.calls, m.trace = [], []
    for r, v in (regs or {}).items():
        m.r[r] = v
    pc = 0x1000
    while pc < 0x1000 + len(code):
        ins = mod.decode(img, pc)
        m.step(ins, pc + ins.size)
        pc += ins.size
    return m


class AdcSbbRe010Visitors(unittest.TestCase):
    def test_all_tools(self):
        for name in TOOLS:
            mod = load(name)
            # adc rax, rbx (48 13 c3) carry in and out
            m = run(mod, bytes.fromhex('4813c3'), {0: (1 << 64) - 1, 3: 0}, cf=1)
            self.assertEqual((m.r[0], m.flags['c'], m.flags['z']), (0, 1, 1), name)
            # sbb rbx, rax (48 19 c3) borrow in
            m = run(mod, bytes.fromhex('4819c3'), {0: 0, 3: 0}, cf=1)
            self.assertEqual((m.r[3], m.flags['c']), ((1 << 64) - 1, 1), name)
            # adc al, bl (12 c3): 0x80+0x7f+1=0, OF clear, upper kept
            m = run(mod, bytes.fromhex('12c3'), {0: 0x1234_0080, 3: 0x7f}, cf=1)
            self.assertEqual((m.r[0], m.flags['c'], m.flags['o']), (0x1234_0000, 1, 0), name)
            # sbb al, bl (1a c3): 0-0xff-1=0, OF clear
            m = run(mod, bytes.fromhex('1ac3'), {0: 0x5600, 3: 0xff}, cf=1)
            self.assertEqual((m.r[0], m.flags['c'], m.flags['o']), (0x5600, 1, 0), name)
            # group-1: adc rax, -1 (48 83 d0 ff) cf=1; sbb rax, 1 (48 83 d8 01) cf=1
            m = run(mod, bytes.fromhex('4883d0ff'), {0: 5}, cf=1)
            self.assertEqual((m.r[0], m.flags['c']), (5, 1), name)
            m = run(mod, bytes.fromhex('4883d801'), {0: 2}, cf=1)
            self.assertEqual((m.r[0], m.flags['c'], m.flags['z']), (0, 0, 1), name)
            # accumulator: adc al, 1 (14 01) cf=1; sbb rax, imm32 (48 1d 01000000) cf=1
            m = run(mod, bytes.fromhex('1401'), {0: 0x77fe}, cf=1)
            self.assertEqual((m.r[0], m.flags['c']), (0x7700, 1), name)
            m = run(mod, bytes.fromhex('481d01000000'), {0: 2}, cf=1)
            self.assertEqual((m.r[0], m.flags['c'], m.flags['z']), (0, 0, 1), name)
            # legacy high-byte adc ah, al (12 e0) refused
            with self.assertRaises(mod.Fault, msg=name):
                run(mod, bytes.fromhex('12e0'))


if __name__ == '__main__':
    unittest.main()
