#!/usr/bin/env python3
"""XCHG rAX, reg (90-97) / NOP in the typed-data and vote-weight interpreters (#115)."""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TD = load('action_wire_typed_data_115')
VW = load('action_wire_vote_weight_writer_115')
VA = 0x400000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.got = []

    def read(self, va, n):
        chunk = self.code[va - VA:va - VA + n]
        return chunk + b'\x90' * (n - len(chunk))


def td_step(code, regs):
    m = TD.Machine.__new__(TD.Machine)
    m.img = FakeImage(code)
    m.regs = [0] * 16
    for r, v in regs.items():
        m.regs[r] = v
    m.zf = m.sf = m.pf = 1
    m.cf = 1
    m.visited = {}
    nxt = m.step(VA)
    return m, nxt


def vw_run(code, regs):
    m = VW.Machine.__new__(VW.Machine)
    m.image = FakeImage(code)
    m.stubs = {}
    m.regs = {n: 0 for n in range(16)}
    m.regs.update(regs)
    m.xmm = {n: 0 for n in range(16)}
    m.mem = {}
    m.zf = m.cf = m.sf = m.of = m.pf = True
    m.calls = []
    m.trace = []
    m.stack_top = VW.STACK_TOP
    m.run(VA)
    return m


class XchgRaxTest(unittest.TestCase):
    def test_typed_data(self):
        # 90 nop: rax untouched (no zero-extension), flags kept
        m, nxt = td_step(b'\x90', {0: 0x1122334455667788})
        self.assertEqual((m.regs[0], nxt, m.cf, m.zf), (0x1122334455667788, VA + 1, 1, 1))
        # 91 xchg eax, ecx: 32-bit swap, both zero-extended
        m, nxt = td_step(b'\x91', {0: 0xaaaaaaaa00000001, 1: 0xbbbbbbbb00000002})
        self.assertEqual((m.regs[0], m.regs[1], nxt), (2, 1, VA + 1))
        # 49 90 xchg rax, r8: REX.B makes 90 a real exchange
        m, nxt = td_step(b'\x49\x90', {0: 0x1122334455667788, 8: 0x99})
        self.assertEqual((m.regs[0], m.regs[8], nxt), (0x99, 0x1122334455667788, VA + 2))
        # 66 91 xchg ax, cx: low 16 bits swap, bits 63:16 preserved
        m, nxt = td_step(b'\x66\x91', {0: 0x1122334455660001, 1: 0x99aabbccddeeff02})
        self.assertEqual((m.regs[0], m.regs[1], nxt),
                         (0x112233445566ff02, 0x99aabbccddee0001, VA + 2))
        # 66 48 91: REX.W overrides 66, full 64-bit swap
        m, nxt = td_step(b'\x66\x48\x91', {0: 0x1122334455667788, 1: 0x99})
        self.assertEqual((m.regs[0], m.regs[1], nxt), (0x99, 0x1122334455667788, VA + 3))
        # 48 97 xchg rax, rdi: full 64-bit swap
        m, _ = td_step(b'\x48\x97', {0: 0x1122334455667788, 7: 0x99aabbccddeeff00})
        self.assertEqual((m.regs[0], m.regs[7]), (0x99aabbccddeeff00, 0x1122334455667788))

    def test_vote_weight(self):
        # 90 nop; c3 ret
        m = vw_run(b'\x90\xc3', {0: 0x1122334455667788})
        self.assertEqual((m.regs[0], m.cf, m.zf), (0x1122334455667788, True, True))
        # 92 xchg eax, edx: 32-bit swap, both zero-extended
        m = vw_run(b'\x92\xc3', {0: 0xaaaaaaaa00000001, 2: 0xbbbbbbbb00000002})
        self.assertEqual((m.regs[0], m.regs[2]), (2, 1))
        # 66 91 xchg ax, cx: low 16 bits swap, upper bits preserved
        m = vw_run(b'\x66\x91\xc3', {0: 0x1122334455660001, 1: 0x99aabbccddeeff02})
        self.assertEqual((m.regs[0], m.regs[1]), (0x112233445566ff02, 0x99aabbccddee0001))
        # 49 97 xchg rax, r15 (REX.W + REX.B)
        m = vw_run(b'\x49\x97\xc3', {0: 0x1122334455667788, 15: 0x99})
        self.assertEqual((m.regs[0], m.regs[15]), (0x99, 0x1122334455667788))


if __name__ == '__main__':
    unittest.main()
