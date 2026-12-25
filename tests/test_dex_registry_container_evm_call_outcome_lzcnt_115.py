#!/usr/bin/env python3
"""LZCNT F3 0F BD in the #115 interpreters.

Neither dex_registry_container_writers_115 nor evm_call_outcome_codec_115
decoded LZCNT, although the container writers already execute its sibling
TZCNT (F3 0F BC) with the same ModRM forms and flag model.  LZCNT counts
leading zeros within the operand width (16 with 66h, 32 by default, 64 with
REX.W), yields the width itself with CF set for a zero source, sets ZF for a
zero count, preserves the upper bits above a 16-bit destination and
zero-extends a 32-bit one.  Without the F3 prefix 0F BD is BSR and stays
unsupported in both.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda blob: []
    _stub.eh_frame_records = lambda blob, sections=None: ([], [])
    _stub.fde_extents = lambda blob: ([], [])
    sys.modules.setdefault(_name, _stub)


def _sx(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


_eng = types.ModuleType("hip3_subrecord_helpers_115")
_eng.TARGET = ROOT / "artifacts/node/115/hl-node"
_eng.SHA115 = "0" * 64
_eng.Reject = type("Reject", (Exception,), {})
_eng.Image = object
_eng.sx = _sx
sys.modules.setdefault("hip3_subrecord_helpers_115", _eng)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DEX = load("dex_registry_container_writers_115")
EVM = load("evm_call_outcome_codec_115")
CODE = 0x400000
DATA = 0x2000_0000
RAX, RCX, R8, R9 = 0, 1, 8, 9
PRESET = 0x1122334455667788
RET = b"\xc3"


class FakeImage:
    def __init__(self, code):
        self.code = bytes(code) + b"\x90" * 16
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        if not (CODE <= va and va + n <= CODE + len(self.code)):
            raise ValueError("outside fake image")
        return self.code[va - CODE:va - CODE + n]


def run_dex(code, regs=None, mem=None):
    machine = DEX.Machine(FakeImage(code), set(), {}, {}, set())
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, raw in (mem or {}).items():
        machine.poke(addr, raw)
    machine.run(CODE)
    return machine


def run_evm(code, regs=None, mem=None):
    machine = EVM.Machine(FakeImage(code), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, raw in (mem or {}).items():
        for k, b in enumerate(raw):
            machine.mem[addr + k] = b
    machine.run(CODE)
    return machine


RUNNERS = (("dex", run_dex), ("evm", run_evm))


class LzcntTest(unittest.TestCase):
    def test_widths_and_zero_source(self):
        # lzcnt eax, ecx / lzcnt rax, rcx / lzcnt ax, cx (both prefix orders)
        cases = [
            ("f30fbdc1", 0x00F00000, 8, False, False),
            ("f30fbdc1", 0, 32, True, False),
            ("f30fbdc1", 0x80000000, 0, False, True),
            ("f3480fbdc1", 1, 63, False, False),
            ("f3480fbdc1", 0, 64, True, False),
            ("66f30fbdc1", 0x0F00, (PRESET & ~0xFFFF) | 4, False, False),
            ("f3660fbdc1", 0, (PRESET & ~0xFFFF) | 16, True, False),
        ]
        for name, run in RUNNERS:
            for code, source, want, cf, zf in cases:
                with self.subTest(runner=name, code=code, source=hex(source)):
                    m = run(bytes.fromhex(code) + RET,
                            {RAX: PRESET, RCX: source})
                    self.assertEqual(m.regs[RAX], want)
                    self.assertEqual(m.cf, cf)
                    self.assertEqual(m.zf, zf)

    def test_memory_and_rex_operands(self):
        for name, run in RUNNERS:
            with self.subTest(runner=name):
                # lzcnt eax, [rcx]
                m = run(bytes.fromhex("f30fbd01") + RET,
                        {RAX: PRESET, RCX: DATA},
                        {DATA: (0x00010000).to_bytes(4, "little")})
                self.assertEqual(m.regs[RAX], 15)
                self.assertFalse(m.cf)
                # lzcnt r8d, r9d  (REX.R + REX.B)
                m = run(bytes.fromhex("f3450fbdc1") + RET,
                        {R8: PRESET, R9: 0xFFFFFFFF})
                self.assertEqual(m.regs[R8], 0)
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)

    def test_bsr_form_rejected(self):
        for name, run in RUNNERS:
            with self.subTest(runner=name):
                # 0f bd c1 without F3 is BSR, still unsupported
                with self.assertRaises(Exception):
                    run(bytes.fromhex("0fbdc1") + RET, {RCX: 1})


if __name__ == "__main__":
    unittest.main()
