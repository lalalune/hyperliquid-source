"""Validated-identity controls for evm_permit_routing115.

The committed RE-011 packet, synthetic images and real local ELF images
are the positive controls; every aliased spelling the old reader
accepted (bool/float addresses, widths and counts, wrapping ranges,
section/relocation/FDE records with missing, extra or self-contradicting
keys, str/list image data, non-ASCII Location paths and anchors, TSV
coercions) must be refused with ValueError.  The pinned node-115 binary
is not needed.
"""

import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import evm_permit_routing115 as subject
from elf_index import sections

PACKET = ROOT / 'research/work-items/RE-011-evm-permit-routing-115'
U64 = 1 << 64


def sec(name='file', address=0x1000, offset=4, size=8, type_=1, flags=6):
    return {'name': name, 'type': type_, 'flags': flags,
            'address': address, 'offset': offset, 'size': size}


def reloc(slot=0x1000, type_=8, symbol=0, addend=0x2000, file_offset=0):
    info = (symbol << 32) | type_
    return {slot: {'slot': slot, 'info': info, 'type': type_, 'symbol': symbol,
                   'addend': addend, 'file_offset': file_offset,
                   'bytes': struct.pack('<QQq', slot, info, addend)}}


class PacketControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / 'evidence.json').read_text())

    def test_tables_validate_and_match_packet_counts(self):
        subject._validate_tables()
        self.assertEqual(
            (len(subject.WITNESSES), len(subject.BRANCHES), len(subject.CALLS),
             len(subject.TABLES), len(subject.SLOTS), len(subject.LOCATIONS),
             len(subject.STARTS)),
            (122, 52, 37, 4, 23, 9, 42))
        self.assertEqual(
            (len(self.record['witnesses']), len(self.record['functions']),
             len(self.record['relocations']), len(self.record['routes']),
             len(self.record['locations']), len(self.record['literal_anchors']),
             len(self.record['filter_comparisons'])),
            (122, 42, 23, 2, 9, 4, 5))
        self.assertEqual(self.record['schema'],
                         're011-node115-evm-permit-routing-v1')
        self.assertEqual(self.record['binary']['sha256'], subject.TARGET_SHA256)
        self.assertEqual([row['label'] for row in self.record['witnesses']],
                         [row[0] for row in subject.WITNESSES])
        self.assertEqual([row['bytes'] for row in self.record['witnesses']],
                         [row[2] for row in subject.WITNESSES])
        self.assertEqual([int(row['start_va'], 16)
                          for row in self.record['functions']],
                         sorted(subject.STARTS))
        self.assertEqual([row['label'] for row in self.record['relocations']],
                         [row[0] for row in subject.SLOTS])
        self.assertEqual([int(row['slot_va'], 16)
                          for row in self.record['locations']],
                         subject.LOCATIONS)
        self.assertEqual([row['method'] for row in self.record['routes']],
                         ['eth_call', 'eth_estimateGas'])
        self.assertEqual([row['initialisation']['selector']
                          for row in self.record['routes']], [0, 0])
        self.assertEqual(self.record['filter_selector']['selector'], 1)

    def test_packet_manifest_canonical_json_and_tsv_rows(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-evm-permit-routing-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'branches.tsv', 'calls.tsv', 'evidence.json', 'methods.tsv', 'states.tsv'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest, name)
        raw = (PACKET / 'evidence.json').read_bytes()
        self.assertEqual(raw, subject._render_json(self.record))
        for name, count in (('branches', 52), ('calls', 37),
                            ('states', 16), ('methods', 2)):
            with (PACKET / (name + '.tsv')).open(newline='') as f:
                rows = list(csv.reader(f, delimiter='\t'))
            self.assertEqual(len(rows) - 1, count, name)
            # The packet TSVs re-render byte-for-byte through the reader.
            rendered = subject.tsv(rows[0], rows[1:])
            self.assertEqual(rendered, (PACKET / (name + '.tsv')).read_bytes(),
                             name)

    def test_packet_branches_calls_and_states_recompute(self):
        with (PACKET / 'branches.tsv').open(newline='') as f:
            branches = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual([row['label'] for row in branches],
                         [row[0] for row in subject.BRANCHES])
        for row in branches:
            site = int(row['site_va'], 16)
            decoded = subject.decode_branch(bytes.fromhex(row['bytes']), site)
            self.assertEqual(
                (decoded['condition'], hex(decoded['fallthrough']),
                 hex(decoded['target'])),
                (row['condition'], row['fallthrough_va'], row['target_va']),
                row['label'])
        with (PACKET / 'calls.tsv').open(newline='') as f:
            calls = list(csv.DictReader(f, delimiter='\t'))
        self.assertEqual([row['label'] for row in calls],
                         [row[0] for row in subject.CALLS])
        for row in calls:
            site = int(row['site_va'], 16)
            raw = bytes.fromhex(row['bytes'])
            decoded = subject.decode_relative(raw + bytes(6 - len(raw)), site)
            self.assertEqual((decoded['kind'], hex(decoded['target'])),
                             (row['kind'], row['direct_target_or_slot_va']),
                             row['label'])
        functions = {int(row['start_va'], 16): int(row['end_va_exclusive'], 16)
                     for row in self.record['functions']}
        with (PACKET / 'states.tsv').open(newline='') as f:
            states = list(csv.DictReader(f, delimiter='\t'))
        for label, base, start, count in subject.TABLES:
            rows = [row for row in states if row['table'] == label]
            self.assertEqual(len(rows), count, label)
            raw = b''.join(bytes.fromhex(row['entry_bytes']) for row in rows)
            destinations = subject.decode_table(raw, base, start,
                                                functions[start], count)
            self.assertEqual([hex(d) for d in destinations],
                             [row['target_va'] for row in rows], label)

    def test_real_elf_sections_read_exactly(self):
        for path in ('/bin/ls', sys.executable):
            data = Path(path).read_bytes()
            secs = sections(data)
            text = next(s for s in secs if s['name'] == '.text')
            off, name = subject.va_offset(secs, text['address'], 16)
            self.assertEqual((off, name), (text['offset'], '.text'))
            self.assertEqual(subject.read_va(data, secs, text['address'], 16),
                             data[text['offset']:text['offset'] + 16])
            # Preserved spelling: bytearray image data reads identically.
            self.assertEqual(
                bytes(subject.read_va(bytearray(data), secs,
                                      text['address'], 16)),
                data[text['offset']:text['offset'] + 16])
            with self.assertRaises(ValueError):
                subject.va_offset(secs, text['address'], text['size'] + 1)


class IdentityReader(unittest.TestCase):
    def test_digest_and_check_digest_are_exact(self):
        self.assertEqual(subject.digest(b'abc'),
                         hashlib.sha256(b'abc').hexdigest())
        subject.check_digest(b'abc', subject.digest(b'abc'))
        for bad in (bytearray(b'abc'), memoryview(b'abc'), 'abc', [97, 98, 99]):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.digest(bad)
        for expected in (subject.digest(b'abc').upper(), 'xyz', 123, None,
                         subject.digest(b'abc') + '00'):
            with self.subTest(expected=expected):
                with self.assertRaises(ValueError):
                    subject.check_digest(b'abc', expected)
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            subject.check_digest(b'corrupted capture')

    def test_sections_and_va_ranges_are_exact(self):
        data = bytes(range(64))
        # Preserved spellings: subset section records (no flags) still read.
        bare = {'name': 'file', 'type': 1, 'address': 0x1000, 'offset': 4,
                'size': 8}
        nobits = {'name': 'no-file', 'type': 8, 'address': 0x1000,
                  'offset': 0, 'size': 8}
        self.assertEqual(subject.read_va(data, [bare, nobits], 0x1001, 3),
                         b'\x05\x06\x07')
        self.assertEqual(subject.read_va(bytearray(data), [sec()], 0x1001, 3),
                         bytearray(b'\x05\x06\x07'))
        bad_calls = [
            lambda: subject.va_offset([sec()], True, 1),
            lambda: subject.va_offset([sec()], 4096.0, 1),
            lambda: subject.va_offset([sec()], 0x1000, True),
            lambda: subject.va_offset([sec()], 0x1000, 0),
            lambda: subject.va_offset([sec()], -1, 1),
            lambda: subject.va_offset([sec(address=U64 - 4, size=8)], U64 - 4, 8),
            lambda: subject.va_offset([sec(offset=-4)], 0x1000, 1),
            lambda: subject.va_offset([sec(type_=False)], 0x1000, 1),
            lambda: subject.va_offset([sec(flags='x')], 0x1000, 1),
            lambda: subject.va_offset(
                [{k: v for k, v in sec().items() if k != 'offset'}], 0x1000, 1),
            lambda: subject.va_offset([dict(sec(), extra=1)], 0x1000, 1),
            lambda: subject.va_offset((sec(),), 0x1000, 1),
            lambda: subject.va_offset([sec(), dict(sec(), name='other')],
                                      0x1000, 1),
            lambda: subject.read_va('x' * 64, [sec()], 0x1001, 3),
            lambda: subject.read_va(list(data), [sec()], 0x1001, 3),
            lambda: subject.read_va(data, [sec(offset=60, size=8)], 0x1000, 8),
        ]
        for call in bad_calls:
            with self.assertRaises(ValueError):
                call()

    def test_expect_bytes_and_decoders_are_exact(self):
        self.assertEqual(subject.expect_bytes(bytearray(b'ab'), b'ab'), b'ab')
        for actual, expected in (([97, 98], b'ab'), (b'ab', 'ab'),
                                 (b'', b''), (b'ab', b'abc')):
            with self.assertRaises(ValueError):
                subject.expect_bytes(actual, expected)
        branch = subject.decode_branch(bytearray(b'\x74\x10'), 0x1000)
        self.assertEqual((branch['condition'], branch['target'],
                          branch['bytes']), ('equal', 0x1012, b'\x74\x10'))
        relative = subject.decode_relative(
            bytearray(b'\xe8\x00\x00\x00\x00\x90'), 0x1000)
        self.assertEqual((relative['kind'], relative['target']),
                         ('call_rel32', 0x1005))
        self.assertEqual(
            subject.lea_target(bytearray(bytes.fromhex('488d0500000000')),
                               0x1000), 0x1007)
        self.assertEqual(
            subject.decode_table(bytearray(struct.pack('<i', 0)),
                                 0x1000, 0x1000, 0x2000, 1), [0x1000])
        bad_calls = [
            lambda: subject.decode_branch([0x74, 0x10], 0x1000),
            lambda: subject.decode_branch(b'\x74\x10', True),
            lambda: subject.decode_branch(b'\x74\x10', 4096.0),
            lambda: subject.decode_branch(b'\x74\x10', -5),
            lambda: subject.decode_branch(b'\x74\x10' + bytes(8), 0x1000),
            lambda: subject.decode_branch(b'\x70\x10', 0x1000),
            lambda: subject.decode_relative(b'\xe8\x00\x00\x00\x00', U64 - 1),
            lambda: subject.decode_relative(bytearray(b'\xe8\x00\x00\x00'), 0x1000),
            lambda: subject.lea_target(bytes.fromhex('488d050000000090'), 0x1000),
            lambda: subject.lea_target(bytes.fromhex('488d0500000000'), -5),
            lambda: subject.decode_table(struct.pack('<i', 0), 4096.0,
                                         0x1000, 0x2000, 1),
            lambda: subject.decode_table(struct.pack('<i', 0), 0x1000,
                                         0x1000, 0x2000, True),
            lambda: subject.decode_table(struct.pack('<i', 0), 0x1000,
                                         0x1000, 0x2000, 1.0),
            lambda: subject.decode_table(struct.pack('<i', -0x1001), 0x1000,
                                         0x1000, 0x2000, 1),
        ]
        for call in bad_calls:
            with self.assertRaises(ValueError):
                call()

    def test_relocations_and_dynamic_symbol_are_exact(self):
        row = struct.pack('<QQq', 0x1000, 8, 0x2000)
        rela = {'name': '.rela.dyn', 'type': 4, 'offset': 0, 'size': 24}
        parsed = subject.parse_relocations(bytearray(row), [rela])
        self.assertEqual(subject.relative_target(parsed, 0x1000), 0x2000)
        self.assertEqual(type(parsed[0x1000]['bytes']), bytes)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            subject.parse_relocations(row + row, [dict(rela, size=48)])
        for data, secs in ((row[:10], [rela]), (row, [dict(rela, size=23)]),
                           (row, [dict(rela, offset=-24)]),
                           (row, [rela, dict(rela)]),
                           ('x' * 24, [rela])):
            with self.assertRaises(ValueError):
                subject.parse_relocations(data, secs)
        # A relocation row must name itself: every field is checked.
        good = reloc()
        self.assertEqual(subject.relative_target(good, 0x1000), 0x2000)
        for mutate in (
                lambda r: r[0x1000].update(slot=0x1008),
                lambda r: r[0x1000].update(info=9),
                lambda r: r[0x1000].update(type=6),
                lambda r: r[0x1000].update(symbol=False),
                lambda r: r[0x1000].update(addend=-1),
                lambda r: r[0x1000].update(file_offset=True),
                lambda r: r[0x1000].update(bytes=bytes(24)),
                lambda r: r[0x1000].update(extra=1),
                lambda r: r[0x1000].pop('symbol')):
            tampered = {0x1000: dict(good[0x1000])}
            mutate(tampered)
            with self.assertRaises(ValueError):
                subject.relative_target(tampered, 0x1000)
        for slot in (True, 4096.0, '0x1000'):
            with self.assertRaises(ValueError):
                subject.relative_target({1: reloc(slot=1)[1]}, slot)
        with self.assertRaises(ValueError):
            subject.relative_target({}, 0x1000)
        # Dynamic symbol: synthetic .dynsym/.dynstr positive control.
        img = bytearray(0x200)
        struct.pack_into('<IBBHQQ', img, 0x40, 1, 0x12, 0, 0, 0, 0)
        img[0x80:0x86] = b'\0bcmp\0'
        dsecs = [{'name': '.dynsym', 'type': 11, 'offset': 0x40, 'size': 24},
                 {'name': '.dynstr', 'type': 3, 'offset': 0x80, 'size': 6}]
        symbol = subject.dynamic_symbol(bytearray(img), dsecs, 0)
        self.assertEqual((symbol['name'], symbol['info']), ('bcmp', 0x12))
        for data, secs, index in (
                (bytes(img), dsecs, True), (bytes(img), dsecs, 0.0),
                (bytes(img[:0x50]), dsecs, 0),
                (bytes(img), [dsecs[0], dict(dsecs[1], type=8)], 0),
                (bytes(img), dsecs + [dict(dsecs[0])], 0),
                (bytes(img), dsecs, 1)):
            with self.assertRaises(ValueError):
                subject.dynamic_symbol(data, secs, index)

    def test_selected_owner_is_exact(self):
        # Preserved spelling: FDE records carrying only start/end.
        selected = {0x1000: ({'start': 0x1000, 'end': 0x1100}, {}),
                    0x2000: ({'start': 0x2000, 'end': 0x2100}, {})}
        self.assertEqual(subject.owner(selected, 0x10ff), 0x1000)
        self.assertEqual(subject.target_owner(selected, 0x2000), 0x2000)
        self.assertIsNone(subject.target_owner(selected, 0x1100))
        bad_calls = [
            lambda: subject.owner(selected, True),
            lambda: subject.owner(selected, 0x1000, 1.0),
            lambda: subject.owner(selected, 0x1000, 0),
            lambda: subject.owner(selected, 0x1100, 0),
            lambda: subject.owner({0x1000: ({'start': 0x1000}, {})}, 0x1000),
            lambda: subject.owner({0x1000: ({'start': 0x2000, 'end': 0x2100},
                                            {})}, 0x1000),
            lambda: subject.owner({0x1000: [{'start': 0x1000, 'end': 0x1100},
                                            {}]}, 0x1000),
            lambda: subject.owner([(0x1000, ({'start': 0x1000, 'end': 0x1100},
                                             {}))], 0x1000),
            lambda: subject.target_owner({1: ({'start': 1, 'end': 2}, {})}, True),
        ]
        for call in bad_calls:
            with self.assertRaises(ValueError):
                call()

    def test_location_anchor_and_small_readers_are_exact(self):
        img = bytearray(0x300)
        path = b'/build/evm_rpc/src/foo.rs'
        img[0x100:0x100 + len(path)] = path
        struct.pack_into('<QII', img, 0x208, len(path), 10, 5)
        secs = [sec(address=0x1000, offset=0, size=0x300)]
        relocations = reloc(slot=0x1200, addend=0x1100)
        record = subject.location_record(bytearray(img), secs, relocations,
                                         0x1200)
        self.assertEqual((record['path_suffix'], record['line'],
                          record['column']),
                         ('evm_rpc/src/foo.rs', 10, 5))
        self.assertEqual(record['path_sha256'],
                         hashlib.sha256(path).hexdigest())
        for mutate in (lambda b: b.__setitem__(0x100, 0xff),
                       lambda b: struct.pack_into('<QII', b, 0x208,
                                                  len(path), 0, 5),
                       lambda b: struct.pack_into('<QII', b, 0x208, 0, 10, 5)):
            tampered = bytearray(img)
            mutate(tampered)
            with self.assertRaises(ValueError):
                subject.location_record(bytes(tampered), secs, relocations,
                                        0x1200)
        with self.assertRaises(ValueError):
            subject.location_record(bytes(img), secs, relocations, True)
        anchor = subject.data_anchor(bytearray(b'hi' + bytes(8)),
                                     [sec(offset=0, size=10)], 0x1000, 2)
        self.assertEqual(anchor['text'], 'hi')
        for call in (
                lambda: subject.data_anchor(b'\xff\xfe' + bytes(8),
                                            [sec(offset=0, size=10)],
                                            0x1000, 2),
                lambda: subject.data_anchor(bytes(16), [sec()], 0x1000, True),
                lambda: subject.call_at(bytes(64), [sec()], True),
                lambda: subject.indirect_offset(
                    bytes.fromhex('ff5028') + bytes(8),
                    [sec(offset=0, size=16)], 0x1000, bytearray(b'\xff\x50')),
                lambda: subject.indirect_offset(bytes(64), [sec()], 0x1000,
                                                b''),
                lambda: subject.displacement(bytes(64), [sec()], 0x1000,
                                             b'\x05', True),
                lambda: subject.displacement(bytes(64), [sec()], 0x1000,
                                             bytearray(b'\x05'), 1),
                lambda: subject.displacement(bytes(64), [sec()], 0x1000,
                                             b'\x05', 1.0),
                lambda: subject.route_record(
                    bytes(64), [sec()], {}, b'eth_call', *([0x1000] * 10)),
                lambda: subject.route_record(
                    bytes(64), [sec()], {}, 'eth_call', *([True] + [0x1000] * 9)),
                lambda: subject.transport_record(bytes(64), [sec()], {}, []),
                lambda: subject.select_fdes(bytes(64), 'nope')):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(
            subject.indirect_offset(bytes.fromhex('ff5028') + bytes(8),
                                    [sec(offset=0, size=16)], 0x1000,
                                    b'\xff\x50'), 0x28)
        raw = bytes.fromhex('488d8318030000')
        self.assertEqual(
            subject.displacement(raw, [sec(offset=0, size=len(raw))], 0x1000,
                                 b'\x48\x8d\x83', 4), 0x318)

    def test_selector_word_synthetic_control(self):
        # Section covering the fixed permit-state load at 0x2a0408a.
        base_va = 0x2a04080
        img = bytearray(0x100)
        struct.pack_into('<I', img, 0x0d, 0x1f2)  # state-load displacement
        img[0x0a:0x0d] = b'\x0f\xb6\x86'
        # Selector store at +0x20: disp = base_offset + state_offset.
        img[0x20:0x23] = b'\x66\xc7\x83'
        struct.pack_into('<IH', img, 0x23, 0x100 + 0x1f2, 0x0028)
        # Base LEA at +0x40 naming future_base_offset 0x100.
        img[0x40:0x43] = b'\x4c\x8d\xa3'
        struct.pack_into('<I', img, 0x43, 0x100)
        secs = [sec(address=base_va, offset=0, size=0x100)]
        result = subject.selector_word(bytes(img), secs, base_va + 0x20,
                                       base_va + 0x40)
        self.assertEqual((result['initial_state'], result['state_offset'],
                          result['selector']), (0x28, 0x1f2, 0))
        for site, base in ((True, base_va + 0x40), (base_va + 0x20, 4096.0),
                           (base_va + 0x21, base_va + 0x40)):
            with self.assertRaises(ValueError):
                subject.selector_word(bytes(img), secs, site, base)

    def test_tsv_and_json_rendering_are_exact(self):
        self.assertEqual(subject.tsv(['a', 'b'], [['x', 1], ['', 0]]),
                         b'a\tb\nx\t1\n\t0\n')
        for columns, rows in (
                (['a'], [['x\ty']]), (['a'], [['x\ny']]),
                (['a', 'b', 'c'], [[None, True, 1.5]]),
                (['a'], [[float('nan')]]), (['a', 'a'], [[1, 2]]),
                (['A'], [[1]]), ('ab', [[1, 2]]),
                (['a'], ([i] for i in range(2))), (['a', 'b'], [[1]]),
                (['a'], [('x',)]), (['a'], [[-1]])):
            with self.assertRaises(ValueError):
                subject.tsv(columns, rows)
        self.assertEqual(subject._render_json({'a': [1, None, 'x']}),
                         b'{\n  "a": [\n    1,\n    null,\n    "x"\n  ]\n}\n')
        cyclic = []
        cyclic.append(cyclic)
        for value in ({'a': float('nan')}, {'a': (1,)}, {1: 'x'},
                      {'a': True}, cyclic, {'a': '\ud800'}):
            with self.assertRaises(ValueError):
                subject._render_json(value)

    def test_frozen_tables_are_validated_whole(self):
        originals = {name: getattr(subject, name) for name in
                     ('WITNESSES', 'BRANCHES', 'CALLS', 'TABLES', 'SLOTS',
                      'LOCATIONS', 'STARTS', 'CONDITIONS')}
        tamperings = [
            ('WITNESSES', originals['WITNESSES'] + [originals['WITNESSES'][0]]),
            ('WITNESSES', [('x', 0x1000, 'AB')] + originals['WITNESSES'][1:]),
            ('WITNESSES', [('x', 0x1000, 'a b')] + originals['WITNESSES'][1:]),
            ('WITNESSES', [['x', 0x1000, 'ab']] + originals['WITNESSES'][1:]),
            ('BRANCHES', [('x', 0x1000, 'nowhere')] + originals['BRANCHES'][1:]),
            ('CALLS', originals['CALLS'] + [('x', True)]),
            ('TABLES', [('x', 0x1000, 0x2000, 4)] + originals['TABLES'][1:]),
            ('SLOTS', originals['SLOTS'] + [('x', originals['SLOTS'][0][1])]),
            ('LOCATIONS', originals['LOCATIONS'] + [originals['LOCATIONS'][0]]),
            ('STARTS', originals['STARTS'] + [originals['STARTS'][0]]),
            ('CONDITIONS', {**originals['CONDITIONS'], 2: 'equal'}),
        ]
        try:
            for name, value in tamperings:
                setattr(subject, name, value)
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        subject._validate_tables()
                setattr(subject, name, originals[name])
        finally:
            for name, value in originals.items():
                setattr(subject, name, value)
        subject._validate_tables()

    def test_build_and_main_refuse_bad_identity_before_writing(self):
        for bad in (bytearray(b'x' * 100), 'x' * 100, b'x' * 100):
            with self.assertRaises(ValueError):
                subject.build(bad)
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            bad, output = root / 'bad.elf', root / 'result'
            bad.write_bytes(b'\x7fELF\x02\x01' + bytes(64))
            self.assertEqual(
                subject.main(['--binary', str(bad), '--out', str(output)]), 2)
            self.assertFalse(output.exists())
            self.assertEqual(
                subject.main(['--binary', str(root / 'missing'),
                              '--out', str(output)]), 2)
            self.assertFalse(output.exists())
            self.assertEqual(subject.main(['--out', 123]), 2)
            self.assertEqual(subject.main('not-a-list'), 2)


if __name__ == '__main__':
    unittest.main()
