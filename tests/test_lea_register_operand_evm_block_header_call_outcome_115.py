#!/usr/bin/env python3
"""LEA with a register operand (mod=3) in the evm-block-header-vec /
evm-call-outcome-codec #115 tools.

LEA r, r/m requires a memory operand: the mod=3 encoding is #UD on
real hardware (objdump decodes ``48 8d c0`` as ``lea (bad),%rax``).
Both decoders accepted it as a register-form LEA: the block-header
tool's linear sweep counted it as a valid 3-byte form (only its
evaluator refused it later), and the call-outcome tool decoded it
and then crashed with an unhandled ValueError unpacking the register
operand as a memory operand in ``Machine.ea``.  The fix refuses the
register form at decode time in both tools; every memory form of LEA
keeps decoding at its exact length.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BLOCK = _load('evm_block_header_vec_115')
CALL = _load('evm_call_outcome_codec_115')


class _Image:
    """Minimal stand-in for the call-outcome tool's Image."""

    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        return self.code[va - ENTRY:].ljust(n, b'\x90')[:n]


def decode(module, hexs):
    code = bytes.fromhex(hexs)
    if module is BLOCK:
        form = module.decode(code.ljust(16, b'\x90'), ENTRY)
        return form['len'], form['reg'], form['rm'][0] == 'm'
    ins = module.decode(_Image(code), ENTRY)
    return ins.length, ins.reg, ins.rm[0] == 'mem'


class LeaRegisterOperandTest(unittest.TestCase):
    def test_register_operand_is_refused_at_decode(self):
        refused = (
            '8dc0',    # lea eax, eax
            '488dc0',  # lea rax, rax
            '488dc8',  # lea rcx, rax
            '488df8',  # lea rdi, rax
            '4c8dc0',  # lea r8, rax (REX.R)
            '498dc0',  # lea rax, r8 (REX.B)
            '4d8dc9',  # lea r9, r9 (REX.R+B)
            '668dc0',  # lea ax, ax
            '8dff',    # lea edi, edi
        )
        for module, exc in ((BLOCK, BLOCK.ToolError), (CALL, CALL.Reject)):
            for hexs in refused:
                with self.subTest(module=module.__name__, code=hexs):
                    with self.assertRaises(exc):
                        decode(module, hexs)

    def test_memory_forms_still_decode_at_exact_length(self):
        valid = (
            ('8d00', 2, 0),              # lea eax, [rax]
            ('488d00', 3, 0),            # lea rax, [rax]
            ('488d4008', 4, 0),          # lea rax, [rax+8]
            ('488d8000010000', 7, 0),    # lea rax, [rax+0x100]
            ('488d042510000000', 8, 0),  # lea rax, [0x10]
            ('488d0510000000', 7, 0),    # lea rax, [rip+0x10]
            ('488d0c25' + '00000000', 8, 1),  # lea rcx, [0]
            ('668d00', 3, 0),            # lea ax, [rax]
            ('4c8d00', 3, 8),            # lea r8, [rax]
            ('498d00', 3, 0),            # lea rax, [r8]
            ('488d448808', 5, 0),        # lea rax, [rax+rcx*4+8]
        )
        for module in (BLOCK, CALL):
            for hexs, length, reg in valid:
                with self.subTest(module=module.__name__, code=hexs):
                    self.assertEqual(decode(module, hexs),
                                     (length, reg, True))

    def test_call_outcome_machine_steps_memory_lea(self):
        code = bytes.fromhex('488d4008c3')  # lea rax, [rax+8]; ret
        machine = CALL.Machine(_Image(code), {})
        machine.regs[0] = 0x1234
        machine.run(ENTRY)
        self.assertEqual(machine.regs[0], 0x123c)


if __name__ == '__main__':
    unittest.main()
