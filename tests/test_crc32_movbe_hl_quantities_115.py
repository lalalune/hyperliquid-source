#!/usr/bin/env python3
"""CRC32 / MOVBE (0F 38 F0/F1) in the hl-quantities #115 emulators.

hl_quantities_deploy_dispatch_115 and hl_quantities_ring_map_115 each carry
their own x86-64 decoder/Machine. Neither had a three-byte 0F 38 arm, so
MOVBE (0F 38 F0/F1) and CRC32 (F2 0F 38 F0/F1) fell through to
"undecodable opcode 0xf" even though both model the ModRM forms, the
operand widths and the memory/register operands these instructions use.

Expected CRC32 values are the reflected Castagnoli (poly 0x82F63B78)
results, e.g. init 0 over byte 0x01 is 0xF26B8303 and init 0xFFFFFFFF
over the ASCII bytes "123456789", final-xored, is the standard CRC-32C
check value 0xE3069283.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

for _name, _attrs in (("elf_index", ("sections",)),
                      ("fde_extents", ("eh_frame_records",))):
    if _name not in sys.modules:
        _stub = types.ModuleType(_name)
        for _attr in _attrs:
            setattr(_stub, _attr, lambda *args, **kwargs: None)
        sys.modules[_name] = _stub


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (load("hl_quantities_deploy_dispatch_115"),
           load("hl_quantities_ring_map_115"))
ENTRY = 0x400000
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)


def run(mod, hexcode, regs=None, mem=None):
    """Decode one instruction and step it on a fresh Machine."""
    code = bytes.fromhex(hexcode)
    code = code + b"\x90" * (16 - len(code))
    row = mod.decode(lambda va, count: code[va - ENTRY:va - ENTRY + count], ENTRY)
    machine = mod.Machine(object())
    machine.regs = [0] * 16
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, data in (mem or {}).items():
        machine.memory.put_bytes(addr, data)
    machine.cf = machine.zf = True
    nxt = machine.step(row)
    return machine, row, nxt


class Crc32MovbeHlQuantities(unittest.TestCase):
    def heap(self, mod):
        return mod.HEAP_BASE + 0x1000

    def test_movbe_load_widths(self):
        for mod in MODULES:
            heap = self.heap(mod)
            # movbe eax, [rcx]: big-endian dword 01 02 03 04 -> 0x01020304,
            # upper half of rax zeroed, flags untouched.
            m, row, nxt = run(mod, "0f38f001",
                              {RAX: 0xDEADBEEF00000000, RCX: heap},
                              {heap: bytes([1, 2, 3, 4, 0xAA])})
            self.assertEqual((row.op, row.size, nxt), ("movbe", 4, ENTRY + 4))
            self.assertEqual(m.regs[RAX], 0x01020304)
            self.assertTrue(m.cf and m.zf)
            # 66h movbe ax, [rcx] preserves bits above 16.
            m, _, _ = run(mod, "660f38f001",
                          {RAX: 0x1122334455667788, RCX: heap},
                          {heap: bytes([0x12, 0x34])})
            self.assertEqual(m.regs[RAX], 0x1122334455661234)
            # REX.W movbe rax, [rcx+8] (disp8).
            m, _, _ = run(mod, "480f38f04108", {RCX: heap},
                          {heap + 8: bytes(range(1, 9))})
            self.assertEqual(m.regs[RAX], 0x0102030405060708)

    def test_movbe_store_widths(self):
        for mod in MODULES:
            heap = self.heap(mod)
            # movbe [rcx], eax stores most-significant byte first and
            # leaves the neighbouring byte alone.
            m, row, _ = run(mod, "0f38f101",
                            {RAX: 0x01020304, RCX: heap},
                            {heap: b"\xee" * 8})
            self.assertEqual(row.op, "movbe")
            self.assertEqual(m.memory.bytes_at(heap, 5),
                             bytes([1, 2, 3, 4, 0xEE]))
            # REX.W movbe [rcx], rax; 66h movbe [rcx], ax.
            m, _, _ = run(mod, "480f38f101",
                          {RAX: 0x0102030405060708, RCX: heap})
            self.assertEqual(m.memory.bytes_at(heap, 8), bytes(range(1, 9)))
            m, _, _ = run(mod, "660f38f101",
                          {RAX: 0x1234, RCX: heap}, {heap: b"\xee" * 4})
            self.assertEqual(m.memory.bytes_at(heap, 4),
                             bytes([0x12, 0x34, 0xEE, 0xEE]))

    def test_crc32_byte_source(self):
        for mod in MODULES:
            heap = self.heap(mod)
            # crc32 eax, cl with cl=1, init 0 -> 0xF26B8303; the 32-bit
            # destination write zeroes the upper half of rax.
            m, row, _ = run(mod, "f20f38f0c1",
                            {RAX: 0xDEADBEEF00000000, RCX: 1})
            self.assertEqual((row.op, row.size), ("crc32", 5))
            self.assertEqual(m.regs[RAX], 0xF26B8303)
            # crc32 eax, byte [rcx] with a nonzero running value:
            # init 0x12345678 over byte 0x9A -> 0x0219ECBB.
            m, _, _ = run(mod, "f20f38f001",
                          {RAX: 0x12345678, RCX: heap}, {heap: b"\x9a"})
            self.assertEqual(m.regs[RAX], 0x0219ECBB)
            # Without REX the byte source 4-7 is AH: crc32 eax, ah reads
            # bits 15:8 of rax (here 0x01), not SPL.
            m, _, _ = run(mod, "f20f38f0c4", {RAX: 0x100, RSP: 0xFF})
            self.assertEqual(m.regs[RAX], 0xF26B8303)
            # REX.R destination: crc32 r8d, cl.
            m, _, _ = run(mod, "f2440f38f0c1", {RCX: 1})
            self.assertEqual(m.regs[8], 0xF26B8303)

    def test_crc32_wider_sources(self):
        for mod in MODULES:
            # crc32 eax, ecx consumes the source low byte first:
            # init 0 over 01 02 03 04 -> 0x6157C733.
            m, _, _ = run(mod, "f20f38f1c1", {RCX: 0x04030201})
            self.assertEqual(m.regs[RAX], 0x6157C733)
            # 66h F2 0F 38 F1: crc32 eax, cx over 01 02 -> 0xF299E880.
            m, _, _ = run(mod, "66f20f38f1c1", {RCX: 0x0201})
            self.assertEqual(m.regs[RAX], 0xF299E880)
            # REX.W crc32 rax, rcx over 01..08 -> 0xCAA1AD0B in the low
            # 32 bits, upper half zeroed even though init had high bits.
            m, _, _ = run(mod, "f2480f38f1c1",
                          {RAX: 0xDEADBEEF00000000,
                           RCX: 0x0807060504030201})
            self.assertEqual(m.regs[RAX], 0xCAA1AD0B)

    def test_crc32_standard_check_value(self):
        # Feeding "123456789" byte by byte from init 0xFFFFFFFF and
        # xoring at the end is the CRC-32C check value 0xE3069283.
        for mod in MODULES:
            heap = self.heap(mod)
            machine = None
            value = 0xFFFFFFFF
            for byte in b"123456789":
                machine, _, _ = run(mod, "f20f38f001",
                                    {RAX: value, RCX: heap},
                                    {heap: bytes([byte])})
                value = machine.regs[RAX]
            self.assertEqual(value ^ 0xFFFFFFFF, 0xE3069283)

    def test_refused_forms_and_controls(self):
        for mod in MODULES:
            for hexcode in ("0f38f0c1",      # movbe register operand
                            "0f38f1c1",      # movbe store register operand
                            "f30f38f001",    # F3 is not a MOVBE/CRC32 prefix
                            "0f38f201",      # other 0F 38 opcode, unmodelled
                            "66f20f38f0c1",  # 66h crc32 byte form unlisted
                            "f20f38f2c1"):   # F2 0F 38 F2 unmodelled
                code = bytes.fromhex(hexcode) + b"\x90" * 10
                with self.assertRaises(mod.EvidenceError, msg=hexcode):
                    mod.decode(lambda va, count: code[:count], ENTRY)
            # Controls: plain MOV load and BSWAP still decode/execute.
            heap = self.heap(mod)
            m, row, _ = run(mod, "8b01", {RCX: heap},
                            {heap: bytes([1, 2, 3, 4])})
            self.assertEqual((row.op, m.regs[RAX]), ("mov", 0x04030201))
            m, row, _ = run(mod, "0fc8", {RAX: 0x01020304})
            self.assertEqual((row.op, m.regs[RAX]), ("bswap", 0x04030201))


if __name__ == "__main__":
    unittest.main()
