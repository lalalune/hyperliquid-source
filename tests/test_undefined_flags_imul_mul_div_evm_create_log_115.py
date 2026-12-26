#!/usr/bin/env python3
"""Undefined SF/ZF/PF (imul/mul) and CF/OF/SF/ZF/PF (div) in the
evm-create-opcodes / evm-log-opcodes #115 tools.

IMUL and MUL define only CF/OF; SF/ZF/AF/PF are undefined.  DIV leaves
every status flag undefined.  Both evaluators left the previous flag
values in place, so a following SETcc/Jcc/CMOVcc (or ADC/SBB after DIV)
silently consumed the stale flags: ``cmp eax,eax; imul eax,eax,3;
sete al`` produced al=1 from the compare's ZF even though the product
is nonzero and ZF is undefined after IMUL.  The fix poisons the
undefined flags (None, like OF already was) and refuses to read a
poisoned flag in cond()/flags_adc()/flags_sbb(); defined CF/OF after
imul/mul and flags redefined by a later instruction keep working.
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


CREATE = _load('evm_create_opcodes_115')
LOG = _load('evm_log_opcodes_115')
MODULES = (CREATE, LOG)


class _Image:
    def __init__(self, code):
        self.buf = code
        self.relative = {}

    def code(self, va, n):
        return self.buf[va - ENTRY:va - ENTRY + n].ljust(n, b'\x90')

    def read(self, va, n):
        raise AssertionError('unexpected image read')

    def section_of(self, va):
        return (None, None)


def run(module, hexs, regs=None):
    code = bytes.fromhex(hexs)
    machine = module.Machine(_Image(code))
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    pc = ENTRY
    while pc < ENTRY + len(code):
        pc = machine.step(pc)
    return machine


class UndefinedFlagsTest(unittest.TestCase):
    def test_imul_poisons_sf_zf_pf_but_defines_cf_of(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # cmp eax,eax (ZF=1); imul eax,eax,3 -> 15, CF=OF=0
                machine = run(module, '39c06bc003', {0: 5})
                self.assertEqual(machine.regs[0], 15)
                self.assertIs(machine.cf, False)
                self.assertIs(machine.of, False)
                self.assertIsNone(machine.zf)
                self.assertIsNone(machine.sf)
                self.assertIsNone(machine.pf)
                # sete must not consume the compare's stale ZF
                with self.assertRaises(module.ToolError):
                    run(module, '39c06bc0030f94c0', {0: 5})
                # setl/setg read poisoned SF after imul: must refuse
                for tail in ('0f9cc0', '0f9fc0'):
                    with self.assertRaises(module.ToolError, msg=tail):
                        run(module, '39c06bc003' + tail, {0: 5})
                # setb reads the defined CF
                machine = run(module, '39c06bc0030f92c0', {0: 5})
                self.assertEqual(machine.regs[0] & 0xFF, 0)
                # overflowing imul defines CF=OF=1
                machine = run(module, '6bc0040f92c0', {0: 0x40000000})
                self.assertEqual(machine.regs[0] & 0xFF, 1)

    def test_log_imul_imm32_poisons_too(self):
        machine = run(LOG, '39c069c003000000', {0: 5})
        self.assertEqual(machine.regs[0], 15)
        self.assertIsNone(machine.zf)
        with self.assertRaises(LOG.ToolError):
            run(LOG, '39c069c0030000000f94c0', {0: 5})

    def test_mul_poisons_sf_zf_pf_but_defines_cf_of(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # cmp eax,eax (ZF=1); mul rcx -> rdx:rax = 15, CF=OF=0
                machine = run(module, '39c048f7e1', {0: 5, 1: 3})
                self.assertEqual((machine.regs[2], machine.regs[0]), (0, 15))
                self.assertIs(machine.cf, False)
                self.assertIs(machine.of, False)
                self.assertIsNone(machine.zf)
                self.assertIsNone(machine.sf)
                self.assertIsNone(machine.pf)
                with self.assertRaises(module.ToolError):
                    run(module, '39c048f7e10f94c0', {0: 5, 1: 3})
                machine = run(module, '48f7e10f92c0', {0: 1 << 63, 1: 2})
                self.assertEqual(machine.regs[0] & 0xFF, 1)  # CF=1

    def test_div_poisons_every_status_flag(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # div rcx: rdx:rax = 10 / 3 -> rax=3, rdx=1
                machine = run(module, '48f7f1', {0: 10, 1: 3, 2: 0})
                self.assertEqual((machine.regs[0], machine.regs[2]), (3, 1))
                for name in ('cf', 'of', 'zf', 'sf', 'pf'):
                    self.assertIsNone(getattr(machine, name), name)
                # setb/sete/seto/setp/setl/setge/setle/setg/adc/sbb
                # must not read stale flags (signed cc12-15 included)
                for tail in ('0f92c0', '0f94c0', '0f90c0', '0f9ac0',
                             '0f9cc0', '0f9dc0', '0f9ec0', '0f9fc0',
                             '11d0', '19d0'):
                    with self.assertRaises(module.ToolError, msg=tail):
                        run(module, '48f7f1' + tail, {0: 10, 1: 3, 2: 0})

    def test_redefined_flags_still_work(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # imul, then cmp eax,15 redefines ZF; sete al = 1
                machine = run(module, '6bc00383f80f0f94c0', {0: 5})
                self.assertEqual(machine.regs[0] & 0xFF, 1)
                # div, then xor eax,eax redefines flags; sete al = 1
                machine = run(module, '48f7f131c00f94c0',
                              {0: 10, 1: 3, 2: 0})
                self.assertEqual(machine.regs[0] & 0xFF, 1)
                # plain defined-flag path unchanged
                machine = run(module, '39c00f94c0', {0: 5})
                self.assertEqual(machine.regs[0] & 0xFF, 1)


if __name__ == '__main__':
    unittest.main()
