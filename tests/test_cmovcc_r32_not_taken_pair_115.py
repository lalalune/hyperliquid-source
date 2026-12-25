"""CMOVcc r32 not-taken semantics for the hl-quantities pair.

Real x86-64 encodings, run through each tool's own decoder/interpreter:
- 0f44c3 c3       cmove eax, ebx; ret   (ZF=0, not taken)
  A not-taken CMOVcc writes nothing: RAX keeps its full 64-bit value.
  Writing the low half back through a 32-bit put() zero-extends it.
- 0f45c3 c3       cmovne eax, ebx; ret  (ZF=0, taken)
  A taken 32-bit CMOVcc does zero-extend the source low half.
- 660f44c3 c3     cmove ax, bx; ret    (ZF=0, not taken)
- 480f44c3 c3     cmove rax, rbx; ret  (ZF=0, not taken)
"""
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
for _name in ('elf_index', 'fde_extents'):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda blob: []
    _stub.eh_frame_records = lambda blob, sections: (None, [])
    sys.modules.setdefault(_name, _stub)

import hl_quantities_deploy_dispatch_115 as deploy  # noqa: E402
import hl_quantities_ring_map_115 as ring  # noqa: E402

MODULES = (deploy, ring)
ENTRY = 0x1000
RAX0 = 0x1122334455667788
RBX0 = 0xAABBCCDDEEFF1234


class FakeImage:
    def __init__(self, code):
        self.blob = code + b'\x90' * 64

    def offset(self, va):
        return va - ENTRY


def run(mod, code):
    machine = mod.Machine(FakeImage(code), {})
    machine.run(ENTRY, {0: RAX0, 3: RBX0})
    return machine


class CmovccR32NotTakenPairTest(unittest.TestCase):
    def test_cmove_eax_not_taken_preserves_full_rax(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('0f44c3c3'))
                self.assertEqual(m.regs[0], RAX0)

    def test_cmovne_eax_taken_zero_extends_source(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('0f45c3c3'))
                self.assertEqual(m.regs[0], RBX0 & 0xFFFFFFFF)

    def test_cmove_ax_not_taken_preserves_full_rax(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('660f44c3c3'))
                self.assertEqual(m.regs[0], RAX0)

    def test_cmove_rax_not_taken_preserves_full_rax(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('480f44c3c3'))
                self.assertEqual(m.regs[0], RAX0)


if __name__ == '__main__':
    unittest.main()
