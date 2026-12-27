#!/usr/bin/env python3
"""Regression tests for native-width reads in bridge_state_serializer_115."""
import importlib.util
import os
import sys
import types
import unittest


def _stub_base():
    """Minimal stand-in for bridge_event_name_codec_115 / fde_extents,
    sufficient to import the tool and run its extra decoder / Machine."""
    b = types.ModuleType('bridge_event_name_codec_115')

    class Reject(Exception):
        pass

    class Insn:
        def __init__(self, **kw):
            self.__dict__.update(kw)
            for k in ('target', 'ext', 'imm', 'reg', 'rm', 'size',
                      'length', 'raw', 'va', 'w', 'op'):
                if k not in self.__dict__:
                    setattr(self, k, None)

    b.Reject, b.Insn = Reject, Insn
    b.MASK = (1 << 64) - 1
    b.STACK_TOP, b.RETURN_SENTINEL, b.CLOBBER = 0x800000, 0xdead, 0xcc
    b.TARGET, b.SHA115 = '/nonexistent', '0' * 64
    b.u64 = lambda v: v & b.MASK

    def sx(v, bits):
        v &= (1 << bits) - 1
        return v - (1 << bits) if v >> (bits - 1) else v

    b.sx = sx

    class Machine:
        def __init__(self, image, stubs=None):
            self.image, self.stubs = image, stubs or {}
            self.regs, self.xmm = [0] * 16, [0] * 16
            self.mem, self.trace, self.calls = {}, [], []
            self.cf = self.zf = self.sf = self.of = False

        def store(self, addr, val, size):
            for i in range(size):
                self.mem[addr + i] = (val >> (8 * i)) & 0xff

        def load(self, addr, size):
            return sum(self.mem.get(addr + i, 0) << (8 * i)
                       for i in range(size))

        def ea(self, rm):
            _, base, index, scale, disp, _ = rm
            addr = disp + (self.regs[base] if base is not None else 0)
            if index is not None:
                addr += self.regs[index] * scale
            return addr & b.MASK

        def get(self, rm, size):
            if rm[0] == 'reg':
                return self.regs[rm[1]] & ((1 << (8 * size)) - 1)
            return self.load(self.ea(rm), size)

        def put(self, dst, val, size):
            mask = (1 << (8 * size)) - 1
            val &= mask
            if dst[0] == 'reg':
                if size >= 4:  # 32-bit writes zero-extend
                    self.regs[dst[1]] = val
                else:
                    self.regs[dst[1]] = (self.regs[dst[1]] & ~mask) | val
            else:
                self.store(self.ea(dst), val, size)

        def xget(self, rm):
            return self.xmm[rm[1]] if rm[0] == 'reg' \
                else self.load(self.ea(rm), 16)

        def setflags(self, r, size, cf=False, of=False):
            r &= (1 << (8 * size)) - 1
            self.zf = r == 0
            self.sf = bool(r >> (8 * size - 1))
            self.cf, self.of = cf, of

    b.Machine = Machine

    class Image:
        def __init__(self, data=b''):
            self.data, self.cache = data, {}

        def read(self, va, n):
            return self.data[va:va + n].ljust(n, b'\0')

    b.Image = Image
    b.decode = lambda image, va: Insn(op='ret', size=8, length=1, va=va)
    b.linear = lambda *a: []
    sys.modules['bridge_event_name_codec_115'] = b
    sys.modules['fde_extents'] = types.ModuleType('fde_extents')


_stub_base()
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    'bridge_state_serializer_115',
    os.path.join(ROOT, 'tools', 'bridge_state_serializer_115.py'))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

ST = {k: 0 for k in (0x160, 0x168, 0x170, 0x178,
                     0x1c0, 0x1c8, 0x1d0, 0x1e4)}


class FakeImage:
    def __init__(self, data):
        self.data, self.cache = data, {}

    def read(self, va, n):
        return self.data[va:va + n].ljust(n, b'\0')


class NativeWidthTest(unittest.TestCase):
    def test_flag_is_a_byte(self):
        # Flag byte +0xb: 0x100 reads as 0 (array header, no names),
        # 0x101 reads as 1 (map header, literal names written).
        ev = mod.model_events(0x100, dict(ST))
        self.assertEqual(ev[0][0], 'begin0')
        self.assertFalse(any(e[0] == 'key' for e in ev))
        ev = mod.model_events(0x101, dict(ST))
        self.assertEqual(ev[0][0], 'begin1')
        self.assertTrue(any(e[0] == 'key' for e in ev))

    def test_ring_and_result_words_are_u64(self):
        wide = 1 << 64
        words = mod.ring_words(mod.ERR_NICHE + wide, 1 + wide, 5, 9)
        self.assertEqual(words, [1, 0, 1, 5, 1, 0, 1, 5, 9])
        self.assertFalse(mod.fail_possible('key', (2 + wide, 0, 0)))
        _, out = mod.model_run(0, dict(ST), 1, (7 + wide, 8, 9))
        self.assertEqual(out, (7, 8, 9))
        st = dict(ST); st[0x1c8] = 3 + wide
        bal = [e for e in mod.model_events(0, st) if e[0] == 'bal'][0]
        self.assertEqual(bal[-1], 3)

    def test_sib_index_not_dropped(self):
        # 4b 6b 04 21 05: imul rax, [r9 + r12], 5 (index field 4
        # with REX.X is r12, not "no index").
        ins = mod.extra_decode(FakeImage(bytes.fromhex('4b6b042105')), 0)
        self.assertEqual(ins.rm, ('mem', 9, 12, 1, 0, False))
        # 48 6b 04 a9 05: imul rax, [rcx + rbp*4], 5.
        ins = mod.extra_decode(FakeImage(bytes.fromhex('486b04a905')), 0)
        self.assertEqual(ins.rm, ('mem', 1, 5, 4, 0, False))
        # 48 6b 44 25 00 05: imul rax, [rbp + 0], 5 (SIB base
        # field 5 with mod=1 is rbp plus disp8).
        ins = mod.extra_decode(FakeImage(bytes.fromhex('486b44250005')), 0)
        self.assertEqual(ins.rm, ('mem', 5, None, 1, 0, False))
        self.assertEqual(ins.length, 6)

    def test_cmov32_not_taken_preserves_upper_half(self):
        # 0f 43 c3: cmovae eax, ebx; CF=1 makes it not taken, so
        # rax is unmodified including its upper half.
        m = mod.Machine(FakeImage(bytes.fromhex('0f43c3c3')), {})
        m.regs[0] = 0x1122334455667788
        m.regs[3] = 0x99
        m.cf = True
        m.run(0)
        self.assertEqual(m.regs[0], 0x1122334455667788)

    def test_controls(self):
        ev = mod.model_events(1, dict(ST))
        self.assertEqual(ev[0][0], 'begin1')
        self.assertTrue(any(e[0] == 'key' for e in ev))
        # cmovae eax, ebx taken: 32-bit write zero-extends.
        m = mod.Machine(FakeImage(bytes.fromhex('0f43c3c3')), {})
        m.regs[0] = 0x1122334455667788
        m.regs[3] = 0x99
        m.cf = False
        m.run(0)
        self.assertEqual(m.regs[0], 0x99)


if __name__ == '__main__':
    unittest.main()
