#!/usr/bin/env python3
"""MOV moffs (A0-A3) in the node #115 TWAP-slice / vault-withdraw evaluators.

Intel SDM: A0/A1 load AL/RAX (operand width) from the 64-bit absolute
address encoded after the opcode, A2/A3 store AL/RAX there; there is
no ModRM byte.  Both tools used to raise "undecodable opcode 0xa0"
(etc.) even though their plain "mov" executor already handles an
absolute memory operand.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("twap_slice_115"), load("vault_withdraw_gate_115")]


def run(module, prefix, opcode, rax=0, seed=b""):
    addr = module.HEAP_BASE + 0x40
    code = prefix + bytes([opcode]) + struct.pack("<Q", addr) + b"\x90" * 8
    row = module.decode(lambda va, n: code[:n], 0x1000)
    mach = module.Machine.__new__(module.Machine)
    mach.memory = module.Memory(None)
    if seed:
        mach.memory.put_bytes(addr, seed)
    mach.regs = [0] * 16
    mach.regs[module.RAX] = rax
    mach.xmm = [0] * 16
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    mach.step(row)
    return row, mach, addr


class MoffsMov(unittest.TestCase):
    def test_load_byte_and_qword(self):
        for module in MODULES:
            seed = struct.pack("<Q", 0x1122334455667788)
            row, mach, _ = run(module, b"", 0xA0, rax=0xFF00, seed=seed)
            self.assertEqual((row.op, row.size, row.width), ("mov", 9, 1),
                             module.__name__)
            self.assertEqual(mach.regs[module.RAX], 0xFF88, module.__name__)
            row, mach, _ = run(module, b"\x48", 0xA1, seed=seed)
            self.assertEqual((row.size, row.width), (10, 8), module.__name__)
            self.assertEqual(mach.regs[module.RAX], 0x1122334455667788,
                             module.__name__)

    def test_load_dword_zero_extends_and_word_preserves(self):
        for module in MODULES:
            seed = struct.pack("<Q", 0x1122334455667788)
            row, mach, _ = run(module, b"", 0xA1, rax=0xFFFFFFFFFFFFFFFF,
                               seed=seed)
            self.assertEqual(row.width, 4, module.__name__)
            self.assertEqual(mach.regs[module.RAX], 0x55667788, module.__name__)
            row, mach, _ = run(module, b"\x66", 0xA1,
                               rax=0x1122334455667788, seed=seed)
            self.assertEqual(row.width, 2, module.__name__)
            self.assertEqual(mach.regs[module.RAX], 0x1122334455667788,
                             module.__name__)

    def test_store_byte_and_qword(self):
        for module in MODULES:
            row, mach, addr = run(module, b"", 0xA2, rax=0xAB)
            self.assertEqual((row.size, row.width), (9, 1), module.__name__)
            self.assertEqual(mach.memory.read(addr, 1), 0xAB, module.__name__)
            row, mach, addr = run(module, b"\x48", 0xA3,
                                  rax=0x1122334455667788)
            self.assertEqual((row.size, row.width), (10, 8), module.__name__)
            self.assertEqual(mach.memory.read(addr, 8), 0x1122334455667788,
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
