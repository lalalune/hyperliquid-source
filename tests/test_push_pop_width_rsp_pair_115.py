"""PUSH/POP width and RSP semantics for the hash-quorum / hip3-limits pair.

Real x86-64 encodings, run through each tool's own decoder/interpreter:
- 54 58 c3          push rsp; pop rax; ret
  PUSH RSP pushes the value RSP had *before* the decrement.
- 51 5c c3          push rcx; pop rsp; ret   (rcx = sentinel slot)
  POP RSP leaves RSP equal to the popped value, not popped+8.
- 66 50 66 5b c3    push ax; pop bx; ret
  Operand-size 16 moves 2 bytes and a 16-bit pop preserves the upper
  bits of the destination register.
- 66 54 66 58 c3    push sp; pop ax; ret
  16-bit push of SP likewise pushes the pre-decrement value.
"""
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
for _name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import hash_quorum_state_wire_115 as hash_quorum  # noqa: E402
import hip3_limits_schema_codec_115 as hip3_limits  # noqa: E402

MODULES = (hash_quorum, hip3_limits)
ENTRY = 0x1000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b'\x90' * (n - len(chunk))


def run(mod, code, regs=None):
    machine = mod.Machine(FakeImage(code), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.run(ENTRY)
    return machine


class PushPopWidthRspPairTest(unittest.TestCase):
    def test_push_rsp_pushes_pre_decrement_value(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # run() pushes the return sentinel first, so RSP at
                # entry is STACK_TOP - 8; that is what PUSH RSP stores.
                m = run(mod, bytes.fromhex('5458c3'))
                self.assertEqual(m.regs[0], mod.STACK_TOP - 8)

    def test_pop_rsp_leaves_popped_value(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # rcx points at the sentinel slot; pop rsp must land
                # exactly there so the following ret consumes it.
                m = run(mod, bytes.fromhex('515cc3'),
                        {1: mod.STACK_TOP - 8})
                self.assertEqual(m.regs[4], mod.STACK_TOP)

    def test_push_pop_16bit_width_and_upper_preservation(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('6650665bc3'),
                        {0: 0x1122334455667788,
                         3: 0xAABBCCDDEEFF1234})
                self.assertEqual(m.regs[3], 0xAABBCCDDEEFF7788)

    def test_push_sp_16bit_pre_decrement_value(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('66546658c3'),
                        {0: 0x1122334455660000})
                expect = 0x1122334455660000 | ((mod.STACK_TOP - 8) & 0xFFFF)
                self.assertEqual(m.regs[0], expect)


if __name__ == '__main__':
    unittest.main()
