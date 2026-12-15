import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from scratch_pair_static import ACCESSOR, direct_callers, relocations


def elf(sections):
    """Minimal ELF64-LE image.

    sections: [(name, type, payload)] plus .shstrtab. The first
    section payload starts at file offset 64, so its address is
    0x1040; each later section follows the previous payload.
    """
    names = b'\0'
    offsets = {}
    for name, _typ, _payload in sections:
        if name not in offsets:
            offsets[name] = len(names)
            names += name.encode() + b'\0'
    shstr_name = len(names)
    names += b'.shstrtab\0'
    body = bytearray(b'\x7fELF\x02\x01' + b'\0' * 58)
    rows = [(0, 0, 0, 0, 0)]
    for name, typ, payload in sections:
        off = len(body)
        body += payload
        rows.append((offsets[name], typ, 0x1000 + off, off,
                     len(payload)))
    shstr_off = len(body)
    body += names
    rows.append((shstr_name, 3, 0, shstr_off, len(names)))
    shoff = len(body)
    for name_off, typ, addr, off, size in rows:
        body += struct.pack('<IIQQQQIIQQ', name_off, typ, 0, addr, off,
                            size, 0, 0, 1, 0)
    struct.pack_into('<Q', body, 40, shoff)
    struct.pack_into('<HHH', body, 58, 64, len(rows), len(rows) - 1)
    return bytes(body)


def rela(*entries):
    return b''.join(struct.pack('<QQq', off, info, addend)
                    for off, info, addend in entries)


def call_to_accessor(base):
    # e8 <disp32> at base targets ACCESSOR.
    return b'\xe8' + struct.pack('<i', ACCESSOR - (base + 5))


class ScratchPairRelaExactTest(unittest.TestCase):
    def test_valid_tables_are_read(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, ACCESSOR),
                                          (0x2008, 8, 0x3000))),
                    ('.text', 1, call_to_accessor(0x1070))])
        by_offset, hits = relocations(data)
        self.assertEqual(hits, [0x2000])
        self.assertEqual(by_offset[0x2008], [(8, 0x3000)])
        # .text payload follows the 48-byte rela table: base 0x1070.
        self.assertEqual(direct_callers(data), 1)

    def test_duplicate_rela_dyn_is_refused(self):
        # relocations() took the first .rela.dyn, so a second table
        # carrying another accessor reference was silently ignored
        # and the exactly-one-cell claim pinned from a partial map.
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, ACCESSOR))),
                    ('.rela.dyn', 4, rela((0x2008, 8, ACCESSOR)))])
        with self.assertRaisesRegex(ValueError, r'exactly one \.rela\.dyn'):
            relocations(data)

    def test_missing_rela_dyn_is_a_value_error(self):
        data = elf([('.text', 1, b'\x90' * 16)])
        with self.assertRaisesRegex(ValueError, r'exactly one \.rela\.dyn'):
            relocations(data)

    def test_nobits_rela_dyn_is_refused(self):
        # SHT_NOBITS occupies no file bytes; reading its offset
        # fabricates relocation records from unrelated bytes.
        data = elf([('.rela.dyn', 8, rela((0x2000, 8, ACCESSOR)))])
        with self.assertRaisesRegex(ValueError, 'NOBITS|RELA'):
            relocations(data)

    def test_non_rela_rela_dyn_is_refused(self):
        data = elf([('.rela.dyn', 1, rela((0x2000, 8, ACCESSOR)))])
        with self.assertRaisesRegex(ValueError, 'RELA'):
            relocations(data)

    def test_truncated_rela_record_is_a_value_error(self):
        # iter_unpack raised struct.error on the partial tail
        # instead of the tool's ValueError contract.
        data = elf([('.rela.dyn', 4,
                     rela((0x2000, 8, ACCESSOR)) + b'\x01')])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_duplicate_text_is_refused(self):
        # direct_callers() scanned only the first .text, so a
        # duplicate could hide a direct caller of the accessor.
        data = elf([('.text', 1, b'\x90' * 16),
                    ('.text', 1, call_to_accessor(0x1050))])
        with self.assertRaisesRegex(ValueError, r'exactly one \.text'):
            direct_callers(data)

    def test_missing_text_is_a_value_error(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, ACCESSOR)))])
        with self.assertRaisesRegex(ValueError, r'exactly one \.text'):
            direct_callers(data)

    def test_nobits_text_is_refused(self):
        data = elf([('.text', 8, call_to_accessor(0x1040))])
        with self.assertRaisesRegex(ValueError, 'NOBITS'):
            direct_callers(data)


if __name__ == '__main__':
    unittest.main()
