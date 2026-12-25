#!/usr/bin/env python3
"""CRC32 F2 0F 38 F0/F1 in the oi-cap-predicate and
quantities-price-map x86-64 interpreters (node #115): Castagnoli
CRC over byte/word/dword/qword sources, flags untouched, MOVBE
(no F2h) and F3h forms fail closed.

Expected values are the raw reflected-polynomial CRC (init as
given, no final xor): feeding b"123456789" byte by byte from 0
gives 0x58E3FA20. Synthetic bytes only; ELF parsers stubbed, no
node #115 binary needed.
"""

import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name, _attrs in (("elf_index", {"sections": lambda blob: []}),
                      ("fde_extents", {"eh_frame_records": lambda blob: []})):
    _stub = types.ModuleType(_name)
    for _key, _value in _attrs.items():
        setattr(_stub, _key, _value)
    sys.modules.setdefault(_name, _stub)

import oi_cap_predicate_115 as oi_cap  # noqa: E402
import quantities_price_map_115 as quantities  # noqa: E402

MODULES = (oi_cap, quantities)
RAX, RCX, RDX, R8, R9 = 0, 1, 2, 8, 9


def run(mod, code, regs=None, mem=None, va=0x1000):
    machine = mod.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, data in (mem or {}).items():
        machine.memory.put_bytes(addr, data)
    machine.cf = machine.zf = machine.pf = True
    machine.sf = machine.of = False
    row = mod.decode(lambda at, count: (code + b"\x90" * 16)[:count], va)
    machine.step(row)
    return machine, row


class Crc32Test(unittest.TestCase):
    def heap(self, mod):
        return mod.HEAP_BASE + 0x100

    def test_byte_source_register_and_memory(self):
        for mod in MODULES:
            heap = self.heap(mod)
            # crc32 eax, cl  with eax=0, cl='1'
            m, row = run(mod, bytes([0xF2, 0x0F, 0x38, 0xF0, 0xC1]),
                         {RAX: 0, RCX: 0x31})
            self.assertEqual((row.op, row.size, row.width, row.cc),
                             ("crc32", 5, 4, 1))
            self.assertEqual(m.regs[RAX], 0xC288CAB2)
            # crc32 eax, byte [rcx], seeded with all ones
            m, _ = run(mod, bytes([0xF2, 0x0F, 0x38, 0xF0, 0x01]),
                       {RAX: 0xFFFFFFFF, RCX: heap}, {heap: b"\x00"})
            self.assertEqual(m.regs[RAX], 0xAD82ACAE)
            # Nine byte steps over b"123456789" from a zero seed.
            crc = 0
            for byte in b"123456789":
                m, _ = run(mod, bytes([0xF2, 0x0F, 0x38, 0xF0, 0xC1]),
                           {RAX: crc, RCX: byte})
                crc = m.regs[RAX]
            self.assertEqual(crc, 0x58E3FA20)

    def test_wide_sources(self):
        for mod in MODULES:
            heap = self.heap(mod)
            # crc32 eax, dword [rcx] over b"1234" in memory order
            m, row = run(mod, bytes([0xF2, 0x0F, 0x38, 0xF1, 0x01]),
                         {RAX: 0, RCX: heap}, {heap: b"1234"})
            self.assertEqual((row.width, row.cc), (4, 4))
            self.assertEqual(m.regs[RAX], 0xBE5DBF29)
            # crc32 rax, qword [rcx] over b"12345678"; 64-bit
            # destination still holds the 32-bit CRC, zero-extended.
            m, row = run(mod, bytes([0xF2, 0x48, 0x0F, 0x38, 0xF1, 0x01]),
                         {RAX: 0xDEADBEEF00000000, RCX: heap},
                         {heap: b"12345678"})
            self.assertEqual((row.width, row.cc), (8, 8))
            self.assertEqual(m.regs[RAX], 0xECAF3210)
            # crc32 eax, word [rcx] over b"12"
            m, row = run(mod, bytes([0xF2, 0x66, 0x0F, 0x38, 0xF1, 0x01]),
                         {RAX: 0, RCX: heap}, {heap: b"12"})
            self.assertEqual((row.width, row.cc), (4, 2))
            crc = 0
            for byte in b"12":
                m2, _ = run(mod, bytes([0xF2, 0x0F, 0x38, 0xF0, 0xC1]),
                            {RAX: crc, RCX: byte})
                crc = m2.regs[RAX]
            self.assertEqual(m.regs[RAX], crc)

    def test_rex_and_flags(self):
        for mod in MODULES:
            heap = self.heap(mod)
            # crc32 r8d, byte [r9]  (REX.R + REX.B after F2h)
            m, _ = run(mod, bytes([0xF2, 0x45, 0x0F, 0x38, 0xF0, 0x01]),
                       {R8: 0, R9: heap}, {heap: b"\xff"})
            self.assertEqual(m.regs[R8], 0xAD7D5351)
            self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                             (True, True, False, False, True))
            # REX makes rm=4 the low byte spl, not ah.
            m, _ = run(mod, bytes([0xF2, 0x40, 0x0F, 0x38, 0xF0, 0xC4]),
                       {RAX: 0, 4: 0x31})
            self.assertEqual(m.regs[RAX], 0xC288CAB2)

    def test_non_crc32_forms_rejected(self):
        for mod in MODULES:
            for code in (bytes([0x0F, 0x38, 0xF0, 0x01]),        # MOVBE
                         bytes([0x0F, 0x38, 0xF1, 0x01]),        # MOVBE
                         bytes([0xF3, 0x0F, 0x38, 0xF0, 0x01]),
                         bytes([0xF2, 0x66, 0x0F, 0x38, 0xF0, 0x01]),
                         bytes([0xF2, 0x0F, 0x38, 0xF0, 0xC4])):  # ah
                with self.assertRaises(mod.EvidenceError):
                    run(mod, code, {RCX: self.heap(mod)})


if __name__ == "__main__":
    unittest.main()
