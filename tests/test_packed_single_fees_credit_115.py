#!/usr/bin/env python3
"""Packed-single ADDPS/SUBPS/MULPS/DIVPS/MINPS/MAXPS (0F 58/5C/59/5E/5D/5F)
in the fees-credit #115 tools.

Both emulators decoded the scalar F3 forms (addss family) and packed
double 66 forms, but the no-prefix packed-single forms were
undecodable.  They operate on four independent float32 lanes.
"""
import importlib.util
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLER = _load('fees_credit_caller_115')
DIST = _load('fees_credit_distribution_115')


def f32(value):
    return struct.unpack('<I', struct.pack('<f', value))[0]


def vec(values):
    return sum(f32(v) << (32 * i) for i, v in enumerate(values))


LEFT = vec([1.5, 4.0, -2.0, 0.0])
RIGHT = vec([0.5, 2.0, 8.0, 0.0])
CASES = {
    'addps': (0x58, vec([2.0, 6.0, 6.0, 0.0])),
    'subps': (0x5C, vec([1.0, 2.0, -10.0, 0.0])),
    'mulps': (0x59, vec([0.75, 8.0, -16.0, 0.0])),
    'divps': (0x5E, vec([3.0, 2.0, -0.25, 0.0]) | 0xFFC00000 << 96),
    'minps': (0x5D, vec([0.5, 2.0, -2.0, 0.0])),
    'maxps': (0x5F, vec([1.5, 4.0, 8.0, 0.0])),
}


class PackedSingleFeesCredit(unittest.TestCase):
    def test_caller(self):
        for op, (opcode, want) in CASES.items():
            with self.subTest(op=op):
                code = bytes([0x0F, opcode, 0xC1])  # op xmm0, xmm1
                row = CALLER.decode(lambda va, n: code.ljust(n, b'\x90'), 0x1000)
                self.assertEqual(row.op, op)
                mach = object.__new__(CALLER.Machine)
                mach.xmm = [0] * 16
                mach.xmm[0], mach.xmm[1] = LEFT, RIGHT
                mach.step_vector(row, row.op)
                self.assertEqual(mach.xmm[0], want)

    def test_distribution(self):
        for op, (opcode, want) in CASES.items():
            with self.subTest(op=op):
                code = bytes([0x0F, opcode, 0xC1])
                ins = DIST.decode_one(code, 0, 0x1000)
                self.assertEqual(ins.op, op)
                mach = DIST.Machine(None, [ins])
                mach.xmm[0] = [LEFT & (1 << 64) - 1, LEFT >> 64]
                mach.xmm[1] = [RIGHT & (1 << 64) - 1, RIGHT >> 64]
                mach.do_sse(ins)
                got = mach.xmm[0][0] | mach.xmm[0][1] << 64
                self.assertEqual(got, want)

    def test_nan_lane_first_wins_and_minmax_second(self):
        # Lane 0: SNaN dest vs QNaN source; addps quiets the first,
        # minps returns the second operand unchanged.
        left = 0x7F800001
        right = 0x7FC00002
        for op, opcode, want in (('addps', 0x58, 0x7FC00001),
                                 ('minps', 0x5D, right),
                                 ('maxps', 0x5F, right)):
            with self.subTest(op=op):
                code = bytes([0x0F, opcode, 0xC1])
                row = CALLER.decode(lambda va, n: code.ljust(n, b'\x90'), 0x1000)
                mach = object.__new__(CALLER.Machine)
                mach.xmm = [0] * 16
                mach.xmm[0], mach.xmm[1] = left, right
                mach.step_vector(row, row.op)
                self.assertEqual(mach.xmm[0] & 0xFFFFFFFF, want)
                ins = DIST.decode_one(code, 0, 0x1000)
                dmach = DIST.Machine(None, [ins])
                dmach.xmm[0] = [left, 0]
                dmach.xmm[1] = [right, 0]
                dmach.do_sse(ins)
                self.assertEqual(dmach.xmm[0][0] & 0xFFFFFFFF, want)


if __name__ == '__main__':
    unittest.main()
