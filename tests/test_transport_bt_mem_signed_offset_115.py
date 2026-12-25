#!/usr/bin/env python3
"""BT/BTR/BTS with a memory bit base: the register index is a signed bit
offset from the memory address (selecting a byte outside the operand),
not masked to the operand width. Only a register bit base masks it.
Covers transport_lz4_compress_115 and transport_registry_map_115.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

for name, attr in (("elf_index", "sections"), ("fde_extents", "eh_frame_records")):
    stub = types.ModuleType(name)
    setattr(stub, attr, lambda *args, **kwargs: ([], []))
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("transport_lz4_compress_115"), load("transport_registry_map_115")]
RBX, RCX, RAX = 3, 1, 0


class BitTestMemoryOffset(unittest.TestCase):
    def run_one(self, mod, code, index, preset):
        """preset: dict offset-from-base -> byte. Returns (machine, base)."""
        machine = mod.Machine(None)
        base = mod.HEAP_BASE + 0x100
        machine.memory.put_bytes(base - 16, bytes(64))
        for offset, value in preset.items():
            machine.memory.put_bytes(base + offset, bytes([value]))
        machine.regs[RBX] = base
        machine.regs[RCX] = index & mod.MASK[8]
        row = mod.decode(lambda va, n: (code + b"\x90" * 16)[:n], 0)
        machine.step(row)
        return machine, base

    def byte(self, machine, base, offset):
        return machine.memory.read(base + offset, 1)

    def test_bts_beyond_operand(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # bts qword [rbx], rcx with rcx=67: byte 8, bit 3.
                m, base = self.run_one(mod, bytes.fromhex("480fab0b"), 67, {i: 0xFF for i in range(8)})
                self.assertFalse(m.cf)
                self.assertEqual(self.byte(m, base, 8), 0x08)
                self.assertEqual([self.byte(m, base, i) for i in range(8)], [0xFF] * 8)
                # Same with the target bit already set: CF reports it.
                m, base = self.run_one(mod, bytes.fromhex("480fab0b"), 67, {8: 0x08})
                self.assertTrue(m.cf)
                self.assertEqual(self.byte(m, base, 8), 0x08)

    def test_btr_negative_offset(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # btr qword [rbx], rcx with rcx=-1: byte -1, bit 7.
                m, base = self.run_one(mod, bytes.fromhex("480fb30b"), -1, {-1: 0xFF})
                self.assertTrue(m.cf)
                self.assertEqual(self.byte(m, base, -1), 0x7F)
                self.assertEqual([self.byte(m, base, i) for i in range(8)], [0] * 8)

    def test_bt_signed_offsets_no_write(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # bt qword [rbx], rcx with rcx=65: byte 8, bit 1.
                m, base = self.run_one(mod, bytes.fromhex("480fa30b"), 65, {8: 0x02, 0: 0x02})
                self.assertTrue(m.cf)
                self.assertEqual(self.byte(m, base, 8), 0x02)
                # rcx=-9: byte -2, bit 7.
                m, base = self.run_one(mod, bytes.fromhex("480fa30b"), -9, {-2: 0x80})
                self.assertTrue(m.cf)
                m, base = self.run_one(mod, bytes.fromhex("480fa30b"), -9, {-2: 0x7F, 7: 0xFF})
                self.assertFalse(m.cf)

    def test_32bit_index_sign_and_range(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # bts dword [rbx], ecx with ecx=33: byte 4, bit 1.
                m, base = self.run_one(mod, bytes.fromhex("0fab0b"), 33, {})
                self.assertFalse(m.cf)
                self.assertEqual(self.byte(m, base, 4), 0x02)
                self.assertEqual([self.byte(m, base, i) for i in range(4)], [0] * 4)
                # ecx=0xfffffff8 is -8 at 32 bits: byte -1, bit 0.
                m, base = self.run_one(mod, bytes.fromhex("0fab0b"), 0xFFFFFFF8, {-1: 0x01})
                self.assertTrue(m.cf)
                self.assertEqual(self.byte(m, base, -1), 0x01)

    def test_in_range_and_register_and_imm_controls(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # In-range memory index still lands inside the operand.
                m, base = self.run_one(mod, bytes.fromhex("480fab0b"), 9, {})
                self.assertEqual(self.byte(m, base, 1), 0x02)
                # Register bit base masks the index: bts rax, rcx, rcx=67 -> bit 3.
                m, base = self.run_one(mod, bytes.fromhex("480fabc8"), 67, {})
                self.assertFalse(m.cf)
                self.assertEqual(m.regs[RAX], 0x08)
                # Immediate index masks to the operand: bt qword [rbx], 0x43 -> bit 3.
                m, base = self.run_one(mod, bytes.fromhex("480fba2343"), 0, {0: 0x08, 8: 0x00})
                self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
