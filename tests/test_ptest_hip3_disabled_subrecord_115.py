#!/usr/bin/env python3
"""PTEST (66 0F38 17) in the hip3-disabled / hip3-subrecord #115 emulators.

Both decoders stopped at the two-byte 0F38 escape, so the three-byte
PTEST xmm, xmm/m128 encoding fell through to 'unsupported opcode
0xf38', although both machines already keep XMM registers and ZF/CF.
PTEST sets ZF when (dst & src) is zero and CF when (~dst & src) is
zero over the full 128 bits, leaves both operands unchanged, and its
legacy-SSE m128 source must be 16-byte aligned.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

for _name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISABLED = _load('hip3_disabled_state_codec_115')
SUBRECORD = _load('hip3_subrecord_helpers_115')
MODULES = (DISABLED, SUBRECORD)

ENTRY = 0x1000
SCRATCH = 0x1000_1000  # 16-byte aligned
MASK128 = (1 << 128) - 1


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b'\xcc' * (n - len(chunk))


def run(module, code, xmm=None, regs=None, mem=None):
    machine = module.Machine(FakeImage(code + b'\xc3'), {})
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, (value, n) in (mem or {}).items():
        machine.store(addr, value, n)
    machine.run(ENTRY)
    return machine


# ptest xmm1, xmm2
PTEST_1_2 = b'\x66\x0f\x38\x17\xca'


class PtestTest(unittest.TestCase):
    def test_flag_combinations_register_form(self):
        cases = [
            # (dst, src, zf, cf)
            (0, 0, True, True),
            (MASK128, 0x0f0f, False, True),
            (0xf0f0, 0x0f0f, True, False),
            (0xff00, 0x0ff0, False, False),
            (1 << 127, 1 << 127, False, True),
            (1 << 127, 1, True, False),
        ]
        for module in MODULES:
            for dst, src, zf, cf in cases:
                with self.subTest(module=module.__name__, dst=dst, src=src):
                    m = run(module, PTEST_1_2, xmm={1: dst, 2: src})
                    self.assertEqual((m.zf, m.cf), (zf, cf))
                    self.assertEqual(m.xmm[1], dst)
                    self.assertEqual(m.xmm[2], src)

    def test_memory_source_and_alignment(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # ptest xmm1, [rbx]
                m = run(module, b'\x66\x0f\x38\x17\x0b',
                        xmm={1: 0xff00}, regs={3: SCRATCH},
                        mem={SCRATCH: (0x00f0, 16)})
                self.assertEqual((m.zf, m.cf), (True, False))
                with self.assertRaises(module.Reject):
                    run(module, b'\x66\x0f\x38\x17\x0b',
                        xmm={1: 0xff00}, regs={3: SCRATCH + 1},
                        mem={SCRATCH + 1: (0x00f0, 16)})

    def test_rex_extended_xmm_registers(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 66 45 0f38 17 ca: ptest xmm9, xmm10
                m = run(module, b'\x66\x45\x0f\x38\x17\xca',
                        xmm={9: MASK128, 10: 0x1234})
                self.assertEqual((m.zf, m.cf), (False, True))

    def test_decode_and_refusals(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                ins = module.decode(FakeImage(PTEST_1_2), ENTRY)
                self.assertEqual((ins.op, ins.reg, ins.rm, ins.size,
                                  ins.length),
                                 ('ptest', 1, ('reg', 2), 16, 5))
                # No 66h prefix: not PTEST.
                with self.assertRaises(module.Reject):
                    module.decode(FakeImage(b'\x0f\x38\x17\xca'), ENTRY)
                # Other 0F38 sub-opcodes stay refused.
                with self.assertRaises(module.Reject):
                    module.decode(FakeImage(b'\x66\x0f\x38\x00\xca'), ENTRY)


if __name__ == '__main__':
    unittest.main()
