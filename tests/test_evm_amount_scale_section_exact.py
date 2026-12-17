"""Fail-closed controls for evm_amount_scale ELF section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import evm_amount_scale as subject

def elf(extra=(), text_flags=6, rela=None, dynsym_size=48):
    # name, type, flags, addr, off, size
    secs = [('', 0, 0, 0, 0, 0),
            ('.text', 1, text_flags, 0x400000, 0x1000, 0x100),
            ('.rodata', 1, 2, 0x401000, 0x2000, 0x40),
            ('.rela.dyn', 4, 2, 0x402000, 0x2100, 24),
            ('.dynsym', 11, 2, 0x403000, 0x2200, dynsym_size),
            ('.dynstr', 3, 2, 0x404000, 0x2300, 16),
            ('.got', 1, 3, 0x405000, 0x2400, 16)]
    secs += list(extra)
    names = b'\0'; offsets = {}
    for name, *_ in secs + [('.shstrtab',)]:
        if name not in offsets:
            offsets[name] = len(names); names += name.encode() + b'\0'
    secs.append(('.shstrtab', 3, 0, 0, 0x3000, len(names)))
    data = bytearray(0x4000)
    data[:6] = b'\x7fELF\x02\x01'
    shoff = 0x3100
    struct.pack_into('<Q', data, 0x28, shoff)
    struct.pack_into('<HHH', data, 0x3a, 64, len(secs), len(secs) - 1)
    for i, (name, typ, flags, addr, off, size) in enumerate(secs):
        struct.pack_into('<IIQQQQIIQQ', data, shoff + i * 64,
                         offsets[name], typ, flags, addr, off, size,
                         0, 0, 1, 0)
    data[0x3000:0x3000 + len(names)] = names
    data[0x1000:0x1010] = bytes(range(16))
    data[0x2000:0x2010] = b'rodata-bytes-123'
    entry = rela or struct.pack('<QQq', 0x405000, 8, 0x401000)
    data[0x2100:0x2100 + len(entry)] = entry
    data[0x2300:0x2310] = b'\0memset\0memcpy\0\0'
    return bytes(data)

class EvmSectionExactTests(unittest.TestCase):
    def test_valid_read_text_rodata_slots(self):
        img = subject.Image(elf())
        self.assertEqual(img.read(0x400000, 4), bytes(range(4)))
        self.assertEqual(img.text()[0], 0x400000)
        self.assertEqual(len(img.text()[1]), 0x100)
        self.assertTrue(img.in_rodata(0x401000, 4))
        self.assertFalse(img.in_rodata(0x400000, 4))
        self.assertEqual(img.slots(), {0x405000: 0x401000})
        self.assertEqual(img.relative_relocs(), {0x405000: 0x401000})
    def test_duplicate_section_name_refused(self):
        with self.assertRaises(subject.EvidenceError):
            subject.Image(elf(extra=[('.text', 1, 6, 0x406000, 0x2500, 16)]))
    def test_non_alloc_overlap_does_not_block_or_decide(self):
        img = subject.Image(elf(extra=[('.debug_info', 1, 0, 0x400000, 0x2600, 0x100)]))
        self.assertEqual(img.read(0x400000, 4), bytes(range(4)))
        img2 = subject.Image(elf(extra=[('.debug_info', 1, 0, 0x500000, 0x2600, 0x100)]))
        with self.assertRaises(subject.EvidenceError):
            img2.read(0x500000, 4)
    def test_duplicate_alloc_mapping_refused(self):
        img = subject.Image(elf(extra=[('.text2', 1, 6, 0x400000, 0x2600, 0x100)]))
        with self.assertRaises(subject.EvidenceError):
            img.read(0x400000, 4)
    def test_bool_and_negative_span_refused(self):
        img = subject.Image(elf())
        for va, size in [(True, 4), (0x400000, True), (0x400000, -1)]:
            with self.assertRaises(subject.EvidenceError):
                img.read(va, size)
    def test_text_wrong_flags_refused(self):
        with self.assertRaises(subject.EvidenceError):
            subject.Image(elf(text_flags=2)).text()
    def test_duplicate_slot_in_rela_plt_refused(self):
        data = bytearray(elf(extra=[('.rela.plt', 4, 2, 0x406000, 0x2500, 24)]))
        data[0x2500:0x2518] = struct.pack('<QQq', 0x405000, 8, 0x402000)
        with self.assertRaises(subject.EvidenceError):
            subject.Image(bytes(data)).slots()
    def test_alloc_relr_and_rel_refused_non_alloc_ignored(self):
        for typ, name in [(19, '.relr.dyn'), (9, '.rel.dyn')]:
            img = subject.Image(elf(extra=[(name, typ, 2, 0x406000, 0x2500, 8)]))
            with self.assertRaises(subject.EvidenceError):
                img.relative_relocs()
        img = subject.Image(elf(extra=[('.relr.debug', 19, 0, 0x406000, 0x2500, 8)]))
        self.assertEqual(img.relative_relocs(), {0x405000: 0x401000})
    def test_dynsym_partial_entry_refused(self):
        with self.assertRaises(subject.EvidenceError):
            subject.Image(elf(dynsym_size=25)).slots()
    def test_slots_glob_dat_stub_still_resolves(self):
        # GLOB_DAT (6) for dynsym index 1 named at dynstr offset 1: memset
        rela = struct.pack('<QQq', 0x405008, (1 << 32) | 6, 0)
        data = bytearray(elf(rela=rela))
        struct.pack_into('<I', data, 0x2200 + 24, 1)
        self.assertEqual(subject.Image(bytes(data)).slots(),
                         {0x405008: subject.MEMSET_STUB})

if __name__ == '__main__':
    unittest.main()
