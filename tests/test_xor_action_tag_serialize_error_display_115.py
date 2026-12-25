"""XOR 31/33 register forms in the action tag-serialize and error-display interpreters (#115)."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import action_tag_serialize_115 as tag  # noqa: E402
import action_wire_error_display_115 as err  # noqa: E402


class Img:
    def __init__(self, blob):
        self.blob = blob

    def byte(self, va):
        return self.blob[va]

    def read(self, va, n):
        return self.blob[va:va + n]


def run_err(code, regs):
    m = err.Machine.__new__(err.Machine)
    m.img, m.payload = Img(code + b'\xc3'), bytearray(err.PSIZE)
    m.stack = bytearray(err.SP0 + 0x40 - err.STACK_LOW)
    m.written, m.xmm = set(), bytes(16)
    m.r = [0] * 16
    m.r[4] = err.SP0
    m.stack[err.SP0 - err.STACK_LOW:err.SP0 - err.STACK_LOW + 8] = err.RET_ADDR.to_bytes(8, 'little')
    for i, v in regs.items():
        m.r[i] = v
    assert m.run(0) == ('ret',)
    return m.r


class XorTests(unittest.TestCase):
    def test_error_display_zeroing_and_width(self):
        r = run_err(bytes.fromhex('31c0'), {0: 0xDEADBEEFCAFEBABE})
        self.assertEqual(r[0], 0)
        r = run_err(bytes.fromhex('31d0'), {0: 0xFFFFFFFF00000000 | 0x0F0F0F0F, 2: 0xF0F0F0F0})
        self.assertEqual(r[0], 0xFFFFFFFF)  # 32-bit xor zero-extends
        r = run_err(bytes.fromhex('4831d0'), {0: 0xFF00FF00FF00FF00, 2: 0x0F0F0F0F0F0F0F0F})
        self.assertEqual(r[0], 0xF00FF00FF00FF00F)
        r = run_err(bytes.fromhex('33c2'), {0: 0x1234, 2: 0x00FF})  # xor eax, edx
        self.assertEqual(r[0], 0x12CB)
        self.assertEqual(r[2], 0x00FF)

    def test_error_display_refusals(self):
        for code in ('3100', '3300', '483100'):  # memory forms stay refused
            with self.assertRaises(err.Reject):
                err.decode(Img(bytes.fromhex(code)), 0)

    def test_tag_serialize_step(self):
        self.assertEqual(tag.step(bytes.fromhex('31c0'), 0), (2, ('xor', 'rax', 'rax', 4)))
        self.assertEqual(tag.step(bytes.fromhex('31d2'), 0), (2, ('xor', 'rdx', 'rdx', 4)))
        self.assertEqual(tag.step(bytes.fromhex('4833c2'), 0), (3, ('xor', 'rax', 'rdx', 8)))
        with self.assertRaises(tag.DecodeError):
            tag.step(bytes.fromhex('3100'), 0)


if __name__ == '__main__':
    unittest.main()
