"""Identity checks for tools/foundation_ehframe_hdr_index.py.

The packet checker attests the .eh_frame_hdr binary-search index of the
pinned node #115 capture. These tests drive the same validated identity
reader over a synthetic ELF carrying one CIE, eight FDEs and an exactly
tiled index table as positive controls, then refuse every re-spelling of
that identity: decoy sections, a re-spelled header tuple or DW_EH_PE
encoding, a gapped or reordered table, CIE/FDE records that do not tile
.eh_frame, and packet values that only alias the derived record.
"""
import copy
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import foundation_ehframe_hdr_index as subject

HDR_VA = 0x400000
FRAME_VA = 0x401000
TEXT_VA = 0x402000
STARTS = [TEXT_VA + i * 0x100 for i in range(8)]
SIZES = [0x40 + i for i in range(8)]


def cie(version=1, aug=b'zR', fde_enc=0x1B, aug_extra=b''):
    body = struct.pack('<I', 0) + bytes([version]) + aug + b'\x00\x01\x78\x10'
    if aug.startswith(b'z'):
        augdata = (bytes([fde_enc]) if b'R' in aug else b'') + aug_extra
        body += bytes([len(augdata)]) + augdata
    body += b'\x00' * ((-len(body) - 4) % 8)
    return struct.pack('<I', len(body)) + body


def fde(frame_off, start, size, extra=b'\x00', cie_ptr=None):
    field_va = FRAME_VA + frame_off + 8
    body = struct.pack('<I', frame_off + 4 if cie_ptr is None else cie_ptr)
    body += struct.pack('<i', start - field_va) + struct.pack('<i', size) + extra
    body += b'\x00' * ((-len(body) - 4) % 8)
    return struct.pack('<I', len(body)) + body


def frame_blob(cie_blob=None, records=None, trailer=b''):
    out = bytearray(cie() if cie_blob is None else cie_blob)
    offsets = []
    if records is None:
        records = [(lambda s, z: lambda off: fde(off, s, z))(s, z)
                   for s, z in zip(STARTS, SIZES)]
    for record in records:
        offsets.append(len(out))
        out += record(len(out)) if callable(record) else record
    return bytes(out) + trailer, offsets


def hdr_blob(offsets, version=1, ptr_enc=0x1B, count_enc=0x03, table_enc=0x3B,
             ptr_target=None, count=None, entries=None, trailer=b''):
    if entries is None:
        entries = [(s, FRAME_VA + o) for s, o in zip(STARTS, offsets)]
    if count is None:
        count = len(entries)
    if ptr_target is None:
        ptr_target = FRAME_VA
    out = bytearray([version, ptr_enc, count_enc, table_enc])
    out += struct.pack('<i', ptr_target - (HDR_VA + 4))
    out += struct.pack('<I', count)
    for start, record in entries:
        out += struct.pack('<i', start - HDR_VA) + struct.pack('<i', record - HDR_VA)
    return bytes(out) + trailer


def build(sections, machine=62, etype=3, ident_version=1, shnum_override=None):
    names = [b''] + [s['name'].encode() for s in sections] + [b'.shstrtab']
    shstr = b''
    name_off = []
    for name in names:
        name_off.append(len(shstr))
        shstr += name + b'\x00'
    body = bytearray(b'\x00' * 64)
    rows = []
    for section in sections:
        content = section.get('content', b'')
        size = section.get('size', len(content))
        while len(body) % 8:
            body.append(0)
        offset = len(body)
        body += content
        if len(content) < size and section.get('type') != 8:
            body += b'\x00' * (size - len(content))
        rows.append((section, offset, size))
    while len(body) % 8:
        body.append(0)
    shstr_off = len(body)
    body += shstr
    while len(body) % 8:
        body.append(0)
    shoff = len(body)
    total = len(sections) + 2
    ident = b'\x7fELF' + bytes([2, 1, ident_version, 0]) + b'\x00' * 8
    body[:64] = struct.pack(
        '<16sHHIQQQIHHHHHH', ident, etype, machine, 1, 0, 0, shoff, 0, 64,
        0, 0, 64, total if shnum_override is None else shnum_override, total - 1)
    def sh(name_o, typ, flags, addr, offset, size, link, info, align, entsize):
        return struct.pack('<IIQQQQIIQQ', name_o, typ, flags, addr, offset,
                           size, link, info, align, entsize)
    null = sections[0].get('_null', {}) if sections else {}
    body += sh(0, 0, 0, 0, 0, null.get('size', 0), null.get('link', 0), 0, 0, 0)
    for i, (section, offset, size) in enumerate(rows):
        body += sh(name_off[i + 1], section.get('type', 1), section.get('flags', 2),
                   section.get('addr', 0x400000 + offset), offset, size,
                   section.get('link', 0), section.get('info', 0),
                   section.get('align', 8), section.get('entsize', 0))
    body += sh(name_off[-1], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(body)


def image(hdr=None, frame=None, secs_kw=None, extra_sections=(), **build_kw):
    frame_data, offsets = frame_blob() if frame is None else frame
    hdr_data = hdr_blob(offsets) if hdr is None else (
        hdr(offsets) if callable(hdr) else hdr)
    sections = [
        {'name': '.eh_frame_hdr', 'type': 1, 'flags': 2, 'addr': HDR_VA,
         'content': hdr_data, 'align': 4},
        {'name': '.eh_frame', 'type': 1, 'flags': 2, 'addr': FRAME_VA,
         'content': frame_data, 'align': 8},
    ]
    sections.extend(extra_sections)
    for key, value in (secs_kw or {}).items():
        index, field = key.split('_', 1)
        sections[int(index)][field] = value
    return build(sections, **build_kw)


class EhFrameHdrIndexIdentityTests(unittest.TestCase):
    def test_synthetic_index_derives_exactly(self):
        derived = subject.derive_identity(image())
        self.assertEqual(derived['eh_frame_hdr']['version'], 1)
        self.assertEqual(derived['eh_frame_hdr']['eh_frame_ptr_enc'], '0x1b')
        self.assertEqual(derived['eh_frame_hdr']['fde_count_enc'], '0x03')
        self.assertEqual(derived['eh_frame_hdr']['table_enc'], '0x3b')
        self.assertEqual(derived['eh_frame_hdr']['eh_frame_ptr'], hex(FRAME_VA))
        self.assertTrue(derived['eh_frame_hdr']['eh_frame_ptr_matches_section'])
        self.assertEqual(derived['eh_frame_hdr']['fde_count'], 8)
        self.assertEqual(derived['eh_frame_hdr']['table_va'], hex(HDR_VA + 12))
        self.assertEqual(derived['eh_frame']['fde_records'], 8)
        self.assertEqual(derived['eh_frame']['nonzero_start_records'], 8)
        self.assertEqual(derived['index']['entries'], 8)
        self.assertEqual(derived['index']['first_start'], hex(STARTS[0]))
        self.assertEqual(derived['index']['last_start'], hex(STARTS[-1]))
        self.assertTrue(derived['index']['monotonic_strict'])
        self.assertEqual(derived['index']['duplicate_starts'], 0)
        self.assertEqual(derived['index']['missing_fde_starts'], 0)
        self.assertEqual(derived['index']['index_only_starts'], 0)
        self.assertEqual([item['start'] for item in derived['index']['slice']],
                         [hex(s) for s in STARTS])
        self.assertEqual(derived['ends_from_fde']['records_checked'], 8)
        self.assertEqual(derived['ends_from_fde']['positive_ranges'], 8)
        self.assertEqual(derived['ends_from_fde']['start_mismatches'], 0)
        self.assertEqual(
            derived['ends_from_fde']['end_differs_from_next_index_start'], 7)
        # The derived record compares equal to itself, exactly typed.
        subject.compare(derived, json.loads(json.dumps(derived)))
        subject.corruption_control(derived, json.loads(json.dumps(derived)))

    def test_extended_section_numbering_still_derives(self):
        img = image(secs_kw={'0__null': {'size': 4}}, shnum_override=0)
        self.assertEqual(subject.derive_identity(img)['index']['entries'], 8)

    def test_section_and_elf_identity_refusals(self):
        cases = [
            ('hdr-nobits', dict(secs_kw={'0_type': 8})),
            ('hdr-nonalloc', dict(secs_kw={'0_flags': 0})),
            ('hdr-writable', dict(secs_kw={'0_flags': 3})),
            ('hdr-entsize', dict(secs_kw={'0_entsize': 9})),
            ('hdr-link', dict(secs_kw={'0_link': 1})),
            ('frame-wrong-type', dict(secs_kw={'1_type': 9})),
            ('frame-info', dict(secs_kw={'1_info': 3})),
            ('frame-nonalloc', dict(secs_kw={'1_flags': 0})),
            ('machine-arm', dict(machine=183)),
            ('etype-rel', dict(etype=1)),
            ('ident-version', dict(ident_version=9)),
        ]
        for label, kw in cases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    subject.derive_identity(image(**kw))
        duplicate = image(extra_sections=[
            {'name': '.eh_frame', 'type': 1, 'flags': 2, 'addr': 0x403000,
             'content': frame_blob()[0]}])
        with self.assertRaises(AssertionError):
            subject.derive_identity(duplicate)
        with self.assertRaises(AssertionError):
            subject.derive_identity(bytearray(image()))
        with self.assertRaises(AssertionError):
            subject.derive_records(image())  # not the pinned digest

    def test_header_and_table_identity_refusals(self):
        def entries_with(offsets, index, pair):
            entries = [(s, FRAME_VA + o) for s, o in zip(STARTS, offsets)]
            entries[index] = pair
            return hdr_blob(offsets, entries=entries)
        cases = [
            ('version-2', lambda o: hdr_blob(o, version=2)),
            ('ptr-enc-abs', lambda o: hdr_blob(o, ptr_enc=0x0B)),
            ('count-enc-uleb', lambda o: hdr_blob(o, count_enc=0x01)),
            ('table-enc-pcrel', lambda o: hdr_blob(o, table_enc=0x1B)),
            ('ptr-mid-frame', lambda o: hdr_blob(o, ptr_target=FRAME_VA + 8)),
            ('count-short', lambda o: hdr_blob(o, count=7)),
            ('count-long', lambda o: hdr_blob(o, count=9)),
            ('table-trailer', lambda o: hdr_blob(o, trailer=b'\x00' * 8)),
            ('start-reordered', lambda o: entries_with(
                o, 1, (STARTS[0], FRAME_VA + o[1]))),
            ('fde-mid-record', lambda o: entries_with(
                o, 0, (STARTS[0], FRAME_VA + o[0] + 4))),
            ('fde-wrong-start', lambda o: entries_with(
                o, 0, (STARTS[0], FRAME_VA + o[1]))),
            ('start-index-only', lambda o: entries_with(
                o, 7, (STARTS[7] + 0x80, FRAME_VA + o[7]))),
        ]
        for label, hdr in cases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    subject.derive_identity(image(hdr=hdr))

    def test_indirect_personality_consumes_one_bounded_slot(self):
        prefix = b'\x01zPLR\x00\x01\x78\x10'
        # Augmentation bytes of node 115's two zPLR CIEs.
        for raw in ('9b11244b051b1b', '9b4d7d12051b1b'):
            record = prefix + b'\x07' + bytes.fromhex(raw)
            parsed = subject.parse_cie(record, 0, FRAME_VA)
            self.assertEqual(parsed['fde_enc'], 0x1B)
        for raw in ('9b11244b', '9a11244b051b1b', '9b11244b059b1b', '9b11244b051b9b'):
            fields = bytes.fromhex(raw)
            # Bytes after the declared augmentation cannot satisfy a short field.
            record = prefix + bytes([len(fields)]) + fields + bytes(8)
            with self.subTest(raw=raw), self.assertRaises(subject.DerivationError):
                subject.parse_cie(record, 0, FRAME_VA)

    def test_augmentation_cannot_consume_the_next_record(self):
        off = len(cie())
        # A continued ULEB128 with no terminating byte in the FDE.
        short = struct.pack('<IIiiB', 13, off + 4, 16, 4, 0x80)
        following = fde(off + len(short), STARTS[1], SIZES[1])
        with self.assertRaisesRegex(subject.DerivationError, 'unterminated ULEB128'):
            subject.parse_eh_frame(cie() + short + following, FRAME_VA)

    def test_cie_fde_stream_identity_refusals(self):
        def records_with(index, record):
            records = [(lambda s, z: lambda off: fde(off, s, z))(s, z)
                       for s, z in zip(STARTS, SIZES)]
            records[index] = record
            return records
        cases = [
            ('cie-version-9', frame_blob(cie_blob=cie(version=9))),
            ('cie-aug-unknown', frame_blob(cie_blob=cie(aug=b'zQ'))),
            ('cie-aug-no-z', frame_blob(cie_blob=cie(aug=b'R'))),
            ('cie-aug-extra', frame_blob(cie_blob=cie(aug_extra=b'\x99'))),
            ('cie-fde-enc-indirect', frame_blob(cie_blob=cie(fde_enc=0x9B))),
            ('trailing-bytes', frame_blob(trailer=b'\x01\x02')),
            ('terminator-then-record', frame_blob(
                trailer=struct.pack('<I', 0) + fde(0, STARTS[0], 0x40))),
            ('fde-length-2', frame_blob(records=records_with(
                0, struct.pack('<I', 2) + b'\x00' * 18))),
            ('fde-size-zero', frame_blob(records=records_with(
                0, lambda off: fde(off, STARTS[0], 0)))),
            ('fde-start-zero', frame_blob(records=records_with(
                0, lambda off: fde(off, 0, SIZES[0])))),
            ('fde-unknown-cie', frame_blob(records=records_with(
                0, lambda off: fde(off, STARTS[0], SIZES[0], cie_ptr=4)))),
            ('fde-aug-overrun', frame_blob(records=records_with(
                0, lambda off: fde(off, STARTS[0], SIZES[0], extra=b'\x7f')))),
        ]
        for label, frame in cases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    subject.derive_identity(image(frame=frame))
        # A zero terminator plus zero padding is the one legal trailer.
        derived = subject.derive_identity(
            image(frame=frame_blob(trailer=struct.pack('<I', 0) + b'\x00' * 4)))
        self.assertEqual(derived['eh_frame']['fde_records'], 8)

    def test_encoded_spelling_refusals(self):
        for label, fn in [
            ('indirect', lambda: subject.encoded(struct.pack('<i', 16), 0, 0x9B, 0x4000, 0x3000)),
            ('omit', lambda: subject.encoded(b'\x00' * 8, 0, 0xFF, 0x4000, 0x3000)),
            ('textrel', lambda: subject.encoded(struct.pack('<i', 16), 0, 0x2B, 0x4000, 0x3000)),
            ('truncated', lambda: subject.encoded(b'\x01\x02', 0, 0x03, 0, 0)),
            ('uleb-noncanonical', lambda: subject.uleb(b'\x80\x00', 0)),
            ('uleb-overflow', lambda: subject.uleb(b'\xff' * 10 + b'\x7f', 0)),
            ('uleb-unterminated', lambda: subject.uleb(b'\x80', 0)),
            ('sleb-noncanonical', lambda: subject.sleb(b'\x80\x00', 0)),
            ('sleb-unterminated', lambda: subject.sleb(b'\x80', 0)),
        ]:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    fn()
        self.assertEqual(subject.uleb(b'\xe5\x8e\x26', 0), (624485, 3))
        self.assertEqual(subject.sleb(b'\x78', 0), (-8, 1))
        self.assertEqual(
            subject.encoded(struct.pack('<i', 16), 0, 0x1B, 0x4000, 0x3000),
            (0x4010, 4))

    def test_packet_comparison_refuses_aliases(self):
        derived = subject.derive_identity(image())
        recorded = json.loads(json.dumps(derived))
        aliases = []
        broken = copy.deepcopy(recorded)
        broken['eh_frame_hdr']['fde_count'] = 8.0
        aliases.append(('float-count', broken))
        broken = copy.deepcopy(recorded)
        broken['eh_frame_hdr']['version'] = True
        aliases.append(('bool-version', broken))
        broken = copy.deepcopy(recorded)
        broken['index']['monotonic_strict'] = 1
        aliases.append(('int-bool', broken))
        broken = copy.deepcopy(recorded)
        broken['extra'] = {}
        aliases.append(('extra-section', broken))
        broken = copy.deepcopy(recorded)
        broken['index']['extra'] = 0
        aliases.append(('extra-key', broken))
        broken = copy.deepcopy(recorded)
        del broken['index']['slice']
        aliases.append(('missing-key', broken))
        for label, packet in aliases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    subject.compare(derived, packet)
        with self.assertRaises(AssertionError):
            subject._strict_json('{"index": {}, "index": {}}')
        with self.assertRaises(AssertionError):
            subject._strict_json('{"index": NaN}')


if __name__ == '__main__':
    unittest.main()
