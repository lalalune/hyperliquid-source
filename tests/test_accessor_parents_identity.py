import os
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import accessor_parents as ap
from accessor_parents import (
    DESCRIPTION_TEXT, IO_VTABLE, body_bytes, body_map, canonical, cell,
    description_string_va, extent_of, header_bases, hx, is_header,
    parent_record, read, relocations, require, slots_of, type_id_const,
)

TEXT = 0x1000
RODATA = 0x2000
DRR = 0x3000
SIBLING = DRR
BASE = DRR + 0x20
NEXT = DRR + 0xA0
ACCESSOR = TEXT + 0x100
TYPE_ID_BODY = TEXT + 0x120
DESC_BODY = TEXT + 0x140
TYPE_ID_CONST = bytes(range(1, 17))
BODIES = (0x1000, 0x1010, 0x1020, 0x1030, 0x1050, 0x1060,
          ACCESSOR, TYPE_ID_BODY, DESC_BODY)
SLOT_TARGETS = {0x18: 0x1010, 0x20: 0x1020, 0x28: SIBLING,
                0x30: 0x1030, 0x38: TYPE_ID_BODY, 0x40: DESC_BODY,
                0x48: 0x1030, 0x50: 0x1050}


def fdes():
    return {va: {'start': va, 'end': va + 0x10, 'bytes': 0x10}
            for va in BODIES}


def build(*, rela_entries=None, rela_type=4, rela_flags=2,
          drr_type=1, drr_flags=3, drr_size=0x100, omit_rela=False,
          omit_data=False, extra_sections=(), rela_tail=b'',
          const=TYPE_ID_CONST, accessor_disp=None,
          raw_cells=None):
    text = bytearray(0x200)
    disp = (IO_VTABLE - (ACCESSOR + 11) if accessor_disp is None
            else accessor_disp)
    text[0x100:0x10C] = (b'\x48\x8d\x47\x38\x48\x8d\x15'
                         + struct.pack('<i', disp) + b'\xc3')
    const_va = RODATA + 0x40
    text[0x120:0x12E] = (b'\x48\x89\xf8\x0f\x10\x05'
                         + struct.pack('<i', const_va - (TYPE_ID_BODY + 10))
                         + b'\x0f\x11\x07\xc3')
    text[0x140:0x14D] = (b'\x48\x8d\x05'
                         + struct.pack('<i', RODATA - (DESC_BODY + 7))
                         + b'\xba\x28\x00\x00\x00\xc3')
    rodata = bytearray(0x80)
    rodata[:len(DESCRIPTION_TEXT)] = DESCRIPTION_TEXT
    rodata[0x40:0x50] = const
    drr = bytearray(drr_size)
    for base, size in ((SIBLING, 32), (BASE, 32), (NEXT, 24)):
        if base - DRR + 0x18 <= drr_size:
            struct.pack_into('<QQ', drr, base - DRR + 8, size, 8)
    for va, value in (raw_cells or {}).items():
        struct.pack_into('<Q', drr, va - DRR, value)
    if rela_entries is None:
        rela_entries = [(SIBLING, 8, 0x1000), (BASE, 8, 0x1000),
                        (NEXT, 8, 0x1060)]
        rela_entries += [(BASE + off, 8, target)
                         for off, target in SLOT_TARGETS.items()]
    rela = b''.join(struct.pack('<QQq', off, (sym << 32) | typ, add)
                    for off, typ, add, *rest in rela_entries
                    for sym in [rest[0] if rest else 0]) + rela_tail
    sections = [
        ('.text', 1, 6, TEXT, bytes(text)),
        ('.rodata', 1, 2, RODATA, bytes(rodata)),
        ('.data.rel.ro', drr_type, drr_flags, DRR, bytes(drr)),
    ]
    if not omit_data:
        sections.append(('.data', 1, 3, DRR + 0x100, bytes(0x40)))
    if not omit_rela:
        sections.append(('.rela.dyn', rela_type, rela_flags, 0x4000, rela))
    sections.append(('.bss', 8, 3, 0x5000, bytes(0x80)))
    sections.append(('.debug', 1, 0, 0x6000, b'DEBUG!' + bytes(0x3A)))
    sections.extend(extra_sections)
    names = b'\0'
    name_offsets = []
    for name, *_ in sections:
        name_offsets.append(len(names))
        names += name.encode() + b'\0'
    shstr_name = len(names)
    names += b'.shstrtab\0'
    blob = bytearray(64)
    rows = [(0, 0, 0, 0, 0, 0)]
    for (name, typ, flags, addr, content), name_off in zip(
            sections, name_offsets):
        offset = len(blob)
        if typ != 8:
            blob += content
        rows.append((name_off, typ, flags, addr, offset, len(content)))
    shstr_offset = len(blob)
    blob += names
    rows.append((shstr_name, 3, 0, 0, shstr_offset, len(names)))
    shoff = len(blob)
    for name_off, typ, flags, addr, offset, size in rows:
        blob += struct.pack('<IIQQQQIIQQ', name_off, typ, flags, addr,
                            offset, size, 0, 0, 8, 0)
    blob[:64] = struct.pack(
        '<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01' + bytes(10), 2, 62, 1,
        TEXT, 0, shoff, 0, 64, 0, 0, 64, len(rows), len(rows) - 1)
    return bytes(blob)


class AccessorParentsIdentityTest(unittest.TestCase):
    def test_positive_synthetic_identity(self):
        data = build()
        self.assertEqual(read(data, TEXT, 4), bytes(4))
        self.assertEqual(read(data, RODATA, len(DESCRIPTION_TEXT)),
                         DESCRIPTION_TEXT)
        rel = relocations(data)
        self.assertEqual(cell(rel, data, BASE), ('RELATIVE', 0x1000))
        self.assertEqual(cell(rel, data, BASE + 8), ('raw', 32))
        bases = header_bases(rel, data, fdes())
        self.assertEqual(bases, [SIBLING, BASE, NEXT])
        self.assertTrue(is_header(rel, data, fdes(), BASE))
        extent = extent_of(rel, data, fdes(), bases, set(bases), BASE)
        self.assertEqual(extent, 0x58)
        slots = slots_of(rel, data, BASE, extent)
        self.assertEqual([s['offset'] for s in slots],
                         ['0x18', '0x20', '0x28', '0x30', '0x38',
                          '0x40', '0x48', '0x50'])
        rec = parent_record(rel, data, fdes(), bases, set(bases), BASE)
        self.assertEqual((rec['vtable'], rec['drop'], rec['self_size'],
                          rec['self_align'], rec['extent']),
                         ('0x3020', '0x1000', 32, 8, '0x58'))
        self.assertEqual(rec['slots']['0x28']['target'], '0x3000')
        self.assertEqual(type_id_const(data, TYPE_ID_BODY),
                         TYPE_ID_CONST.hex())
        self.assertEqual(description_string_va(data, DESC_BODY), RODATA)
        self.assertEqual(body_bytes(fdes(), 0x1010), 0x10)
        self.assertIsNone(body_bytes(fdes(), 0x9999))
        self.assertEqual(hx(0x3020), '0x3020')
        self.assertEqual(canonical({'b': [1, True, None], 'a': 'x'}),
                         '{\n "a": "x",\n "b": [\n  1,\n  true,\n'
                         '  null\n ]\n}\n')
        require(True, 'ok')

    def test_read_is_one_allocated_file_backed_mapping(self):
        data = build()
        overlap = build(extra_sections=[('.text.shadow', 1, 6, TEXT,
                                         b'XXXX' + bytes(0x1FC))])
        cases = [
            (data, 0x5000, 8),          # SHT_NOBITS .bss has no file bytes
            (data, 0x6000, 6),          # non-allocated .debug
            (overlap, TEXT, 4),         # ambiguous overlapping mapping
            (data, DRR + 0xF8, 16),     # spans .data.rel.ro into .data
            (data, TEXT, 0), (data, TEXT, -1), (data, TEXT, True),
            (data, TEXT, 1.0), (data, True, 4), (data, -1, 4),
            (bytearray(data), TEXT, 4), (data, 0x9000, 4),
        ]
        for blob, va, size in cases:
            with self.subTest(va=va, size=size, blob=type(blob).__name__):
                with self.assertRaises(ValueError):
                    read(blob, va, size)

    def test_relocations_read_exactly(self):
        good = [(BASE, 8, 0x1000)]
        variants = [
            {'omit_rela': True},
            {'rela_type': 8}, {'rela_type': 1}, {'rela_flags': 0},
            {'rela_tail': b'\0' * 8},
            {'rela_entries': good + good},                  # duplicate slot
            {'rela_entries': [(BASE, 8, 0x1000, 7)]},       # RELATIVE sym
            {'rela_entries': [(BASE, 8, -1)]},              # negative VA
            {'rela_entries': [(BASE + 4, 8, 0x1000)]},      # unaligned
            {'rela_entries': [(0x6000, 8, 0x1000)]},        # non-alloc slot
            {'rela_entries': [(0x9000, 8, 0x1000)]},        # unmapped slot
            {'extra_sections': [('.rela.dyn', 4, 2, 0x7000, b'')]},
        ]
        for kwargs in variants:
            with self.subTest(kwargs=str(kwargs)):
                with self.assertRaises(ValueError):
                    relocations(build(**kwargs))
        # R_X86_64_COPY slots legitimately live in allocated .bss.
        rel = relocations(build(rela_entries=[(0x5000, 5, 0, 3)]))
        self.assertEqual(rel['map'][0x5000]['type'], 5)

    def test_cells_and_headers_do_not_read_raw_relocations(self):
        data = build(rela_entries=[(BASE, 8, 0x1000),
                                   (BASE + 8, 6, 0, 3)])
        rel = relocations(data)
        with self.assertRaises(ValueError):
            cell(rel, data, BASE + 8)   # GLOB_DAT cell is not raw 32
        self.assertFalse(is_header(rel, data, fdes(), BASE))
        data = build()
        rel = relocations(data)
        for bad_rel in (None, {}, {'map': []},
                        {'map': {BASE: {'type': True, 'addend': 0x1000}}},
                        {'map': {BASE: {'type': 8, 'addend': -1}}},
                        {'map': {BASE: {'type': 8}}}):
            with self.subTest(rel=str(bad_rel)):
                with self.assertRaises(ValueError):
                    cell(bad_rel, data, BASE)
        with self.assertRaises(ValueError):
            cell(rel, data, BASE + 4)

    def test_header_scan_stays_inside_data_rel_ro(self):
        # No following section: the last cells are not headers, and
        # scanning them must not raise.
        data = build(omit_data=True)
        rel = relocations(data)
        self.assertFalse(is_header(rel, data, fdes(), DRR + 0xF0))
        self.assertEqual(header_bases(rel, data, fdes()),
                         [SIBLING, BASE, NEXT])
        variants = [
            {'drr_type': 8}, {'drr_type': 7}, {'drr_flags': 2},
            {'drr_flags': 0}, {'drr_size': 0x104},
            {'extra_sections': [('.data.rel.ro', 1, 3, 0x7000,
                                 bytes(0x18))]},
        ]
        for kwargs in variants:
            with self.subTest(kwargs=str(kwargs)):
                blob = build(**kwargs)
                with self.assertRaises(ValueError):
                    header_bases(relocations(blob), blob, fdes())

    def test_extent_slots_and_parent_record_are_validated(self):
        data = build()
        rel = relocations(data)
        bases = [SIBLING, BASE, NEXT]
        bad_calls = [
            lambda: extent_of(rel, data, fdes(), [BASE, SIBLING, NEXT],
                              set(bases), BASE),
            lambda: extent_of(rel, data, fdes(), bases + [NEXT],
                              set(bases), BASE),
            lambda: extent_of(rel, data, fdes(), bases, {BASE}, BASE),
            lambda: extent_of(rel, data, fdes(), bases, set(bases),
                              BASE + 8),
            lambda: slots_of(rel, data, BASE, 0x10),
            lambda: slots_of(rel, data, BASE, 0x1C),
            lambda: slots_of(rel, data, BASE, True),
            lambda: parent_record(rel, data, fdes(), bases, set(bases),
                                  BASE + 8),
        ]
        for call in bad_calls:
            with self.assertRaises(ValueError):
                call()
        # A parent whose slot stream stops early has no 0x50 slot to
        # record; it must refuse instead of recording None targets.
        entries = [(SIBLING, 8, 0x1000), (BASE, 8, 0x1000),
                   (NEXT, 8, 0x1060), (BASE + 0x18, 8, 0x1010)]
        blob = build(rela_entries=entries)
        with self.assertRaises(ValueError):
            parent_record(relocations(blob), blob, fdes(), bases,
                          set(bases), BASE)
        # Relocation entries past the section end do not extend a vtable.
        entries = ([(SIBLING, 8, 0x1000), (BASE, 8, 0x1000),
                    (NEXT, 8, 0x1060)]
                   + [(NEXT + off, 8, 0x1010)
                      for off in range(0x18, 0x68, 8)])
        blob = build(rela_entries=entries)
        extent = extent_of(relocations(blob), blob, fdes(), bases,
                           set(bases), NEXT)
        self.assertLessEqual(NEXT + extent, DRR + 0x100)

    def test_body_and_scalar_readers_are_exact(self):
        data = build(const=bytes(16))
        with self.assertRaises(ValueError):
            type_id_const(data, TYPE_ID_BODY)
        with self.assertRaises(ValueError):
            type_id_const(build(), True)
        with self.assertRaises(ValueError):
            description_string_va(build(), float(DESC_BODY))
        for bad in (True, 0, -1, '16'):
            rows = fdes()
            rows[0x1010] = {'start': 0x1010, 'end': 0x1020, 'bytes': bad}
            with self.subTest(bytes=bad):
                with self.assertRaises(ValueError):
                    body_bytes(rows, 0x1010)
        for value in (-1, True, 1.5, '0x10'):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    hx(value)
        for payload in ({'x': float('nan')}, {'x': float('inf')},
                        {'x': 1.0}, {'x': (1, 2)}, {1: 'x'},
                        {'x': b'bytes'}):
            with self.subTest(payload=str(payload)):
                with self.assertRaises(ValueError):
                    canonical(payload)
        for condition in (1, 'yes', None):
            with self.assertRaises(ValueError):
                require(condition, 'no')

    def test_body_map_refuses_duplicate_and_inverted_rows(self):
        original = ap.fde_extents
        try:
            ap.fde_extents = lambda data: (None, [
                {'start': 0x1000, 'end': 0x1010},
                {'start': 0x1010, 'end': 0x1010},   # zero-length: dropped
                {'start': 0x1020, 'end': 0x1030}], None)
            self.assertEqual(sorted(body_map(b'x')), [0x1000, 0x1020])
            for rows in (
                    [{'start': 0x1000, 'end': 0x1010},
                     {'start': 0x1000, 'end': 0x1020}],
                    [{'start': 0x1010, 'end': 0x1000}],
                    [{'start': True, 'end': 0x1010}],
                    [{'start': 0x1000}],
                    [{'start': 0x1000, 'end': 0x1010, 'bytes': 1}]):
                ap.fde_extents = lambda data, rows=rows: (None, rows, None)
                with self.subTest(rows=str(rows)):
                    with self.assertRaises(ValueError):
                        body_map(b'x')
        finally:
            ap.fde_extents = original

    def test_field_accessor_shape_is_read_whole(self):
        reader = getattr(ap, 'field_accessor_target', None)
        self.assertIsNotNone(reader,
                             'one validated field-accessor reader')
        self.assertEqual(reader(build(), ACCESSOR), IO_VTABLE)
        wrong = build(accessor_disp=0x1234)
        with self.assertRaises(ValueError):
            reader(wrong, ACCESSOR)

    def test_real_binaries_parse(self):
        checked = 0
        for path in ('/bin/ls', '/usr/bin/python3.12'):
            if not os.path.exists(path):
                continue
            data = Path(path).read_bytes()
            rel = relocations(data)
            self.assertTrue(rel['map'])
            from elf_index import sections
            if any(s['name'] == '.data.rel.ro' for s in sections(data)):
                bases = header_bases(rel, data, {})
                self.assertIsInstance(bases, list)
            checked += 1
        if not checked:
            self.skipTest('no real ELF binary available')


if __name__ == '__main__':
    unittest.main()
