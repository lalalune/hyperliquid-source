# SPDX-License-Identifier: MIT
"""Validated-identity controls for tools/abci_greeting_115.py.

Positive controls: the committed packet (strict reader + MANIFEST), a
synthetic ELF image (section mapping, RELATIVE relocations), the
selected windows/transfers/flow/witnesses/constants read back from the
pinned window bytes, and the synthetic unsigned/bucket models.
Negative controls: bool/float/str spellings that used to alias the exact
value, malformed section/container records, and packet tampering.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import abci_greeting_115 as subject

PACKET = ROOT / 'research' / 'work-items' / 'RE-017-abci-greeting-115'


def window_reader():
    blob = {}
    for _name, addr, raw_hex in subject.WINDOWS:
        for index, byte in enumerate(bytes.fromhex(raw_hex)):
            blob[addr + index] = byte
    return lambda addr, size: bytes(blob[addr + i] for i in range(size))


def synthetic_elf():
    """Minimal ELF64-LE image: .text, .rela.dyn, .shstrtab."""
    text = b'\x90' * 16 + b'hello'
    rela = struct.pack('<QQq', 0x5000, 8, 0x1234)
    names = [b'', b'.text', b'.rela.dyn', b'.shstrtab']
    shstr = b'\x00'
    name_off = []
    for name in names[1:]:
        name_off.append(len(shstr))
        shstr += name + b'\x00'
    blobs = [(1, 6, 0x1000, text), (4, 3, 0x2000, rela), (3, 0, 0, shstr)]
    offset = 64
    sections = [(0, 0, 0, 0, 0, 0)]
    body = b''
    for (typ, flags, addr, blob), noff in zip(blobs, name_off):
        sections.append((noff, typ, flags, addr, offset, len(blob)))
        body += blob
        offset += len(blob)
    header = bytearray(64)
    header[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', header, 40, offset)
    struct.pack_into('<HHH', header, 58, 64, len(sections), len(sections) - 1)
    table = b''.join(
        struct.pack('<IIQQQQIIQQ', noff, typ, flags, addr, off, size,
                    0, 0, 1, 0)
        for noff, typ, flags, addr, off, size in sections)
    return bytes(header) + body + table


class PacketIdentity(unittest.TestCase):
    def test_committed_packet_reads_strictly(self):
        files = subject.read_packet(PACKET)
        self.assertEqual(len(files), 15)
        summary = json.loads(files['summary.json'])
        self.assertEqual(summary['binary_sha256'], subject.TARGET)
        self.assertEqual(summary['selected_fde_count'], 20)
        self.assertEqual(summary['selected_window_count'], 97)
        self.assertEqual(summary['tracked_copy_and_move_count'], 42)

    def write_packet(self, root, mutate):
        files = {p.name: p.read_bytes() for p in sorted(PACKET.iterdir())}
        mutate(files)
        for name, blob in files.items():
            (root / name).write_bytes(blob)

    def honest_manifest(self, files):
        names = sorted(set(files) - {'MANIFEST.sha256'})
        files['MANIFEST.sha256'] = ''.join(
            f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n"
            for n in names).encode()

    def test_packet_tampering_is_rejected_by_the_reader(self):
        def count_float(files):
            summary = json.loads(files['summary.json'])
            summary['selected_fde_count'] = 20.0
            files['summary.json'] = (
                json.dumps(summary, indent=2, sort_keys=True) + '\n').encode()
            self.honest_manifest(files)

        def count_drift(files):
            summary = json.loads(files['summary.json'])
            summary['selected_window_count'] += 1
            files['summary.json'] = (
                json.dumps(summary, indent=2, sort_keys=True) + '\n').encode()
            self.honest_manifest(files)

        def dup_key(files):
            files['summary.json'] = files['summary.json'].replace(
                b'"selected_fde_count": 20',
                b'"selected_fde_count": 20, "selected_fde_count": 20')
            self.honest_manifest(files)

        def nan_count(files):
            files['summary.json'] = files['summary.json'].replace(
                b'"selected_fde_count": 20', b'"selected_fde_count": NaN')
            self.honest_manifest(files)

        def blank_tsv_line(files):
            files['windows.tsv'] += b'\n'
            self.honest_manifest(files)

        def renamed_window(files):
            files['windows.tsv'] = files['windows.tsv'].replace(
                b'constructor_first_alloc', b'constructor_first_allox', 1)
            self.honest_manifest(files)

        def model_drift(files):
            files['uint_model.tsv'] = files['uint_model.tsv'].replace(
                b'251\tfbfb00', b'251\tfbfb01')
            self.honest_manifest(files)

        def manifest_drift(files):
            files['windows.tsv'] += b'x'

        def extra_file(files):
            files['extra.tsv'] = b'x\n'

        def lone_readme(files):
            del files['MANIFEST.sha256']

        for mutate in (count_float, count_drift, dup_key, nan_count,
                       blank_tsv_line, renamed_window, model_drift,
                       manifest_drift, extra_file, lone_readme):
            with self.subTest(mutate=mutate.__name__), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.write_packet(root, mutate)
                with self.assertRaises(ValueError):
                    subject.read_packet(root)


class SectionAndDigestIdentity(unittest.TestCase):
    SEC = {'name': '.text', 'type': 1, 'flags': 6, 'address': 0x1000,
           'size': 0x100, 'offset': 0x200}

    def test_mapping_positive_and_aliases(self):
        sec, off = subject.mapping([self.SEC], 0x10ff, 1, executable=True)
        self.assertEqual((sec['name'], off), ('.text', 0x2ff))
        low = dict(self.SEC, address=0, offset=0)
        bad = [
            ([low], True, 1, False),                    # bool address
            ([self.SEC], 0x1000, True, False),          # bool length
            ([dict(self.SEC, flags=2)], 0x1000, 1, 'yes'),
            ([dict(self.SEC, size=256.0)], 0x1000, 1, False),
            ([dict(self.SEC, offset=-0x100)], 0x1000, 1, False),
            ([{'type': 1}], 0x1000, 1, False),          # missing fields
            ({'a': self.SEC}, 0x1000, 1, False),        # dict of sections
            ('x', 0x1000, 1, False),
            ([dict(self.SEC, extra=1)], 0x1000, 1, False),
        ]
        for secs, addr, length, executable in bad:
            with self.subTest(addr=addr, length=length), \
                    self.assertRaises(ValueError):
                subject.mapping(secs, addr, length, executable=executable)

    def test_synthetic_elf_and_digest_identity(self):
        data = synthetic_elf()
        secs = subject.sections(data)
        self.assertEqual(
            subject.read_va(bytearray(data), secs, 0x1010, 5), b'hello')
        self.assertEqual(
            subject.relative_relocations(data, secs, [0x5000]),
            {0x5000: 0x1234})
        for bad in ([1, 2], 'x', None, 42):
            with self.subTest(data=bad), self.assertRaises(ValueError):
                subject.verify_digest(bad)
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            subject.verify_digest(bytearray(data))


class DecoderIdentity(unittest.TestCase):
    def test_selected_transfers_from_window_bytes(self):
        read = window_reader()
        covered = 0
        for label, site, target in subject.TRANSFERS:
            try:
                _kind, actual, _raw = subject.direct_transfer(read, site)
            except KeyError:
                continue    # site bytes are not in a selected window
            self.assertEqual(actual, target, label)
            covered += 1
        self.assertGreaterEqual(covered, 77)

    def test_direct_transfer_aliases(self):
        read = lambda addr, size: b'\xe8\x00\x00\x00\x00'[:size]
        self.assertEqual(subject.direct_transfer(read, 0x1000)[1], 0x1005)
        for bad_read, addr in (
                (read, True), (read, 4096.0), (read, 'x'),
                (lambda a, n: b'\xe8', 0x1000),
                (lambda a, n: [0xe8, 0, 0, 0, 0][:n], 0x1000),
                (lambda a, n: b'\xe9\x00\x00\x00\x80'[:n], 0)):
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                subject.direct_transfer(bad_read, addr)

    def test_rel_table_and_relocation_aliases(self):
        raw = struct.pack('<i', 0)
        read = lambda addr, size: raw[:size]
        self.assertEqual(
            subject.decode_rel_table(read, 0x1000, 1, 0, 0x2000),
            [(0, 0x1000)])
        for args in ((read, 0x1000, True, 0, 0x2000),
                     (read, 4096.0, 1, 0, 0x2000),
                     (read, 0x1000, 1, 0.0, 8192.0),
                     (lambda a, n: b'\x00', 0x1000, 1, 0, 0x2000)):
            with self.subTest(args=args[1:]), self.assertRaises(ValueError):
                subject.decode_rel_table(*args)
        rela = {'name': '.rela.dyn', 'type': 4, 'offset': 0, 'size': 24}
        record = struct.pack('<QQq', 1, 8, 0x1234)
        self.assertEqual(
            subject.relative_relocations(record, [rela], [1]), {1: 0x1234})
        for wanted in ([True], [1.0], [1, 1], [], 'x'):
            with self.subTest(wanted=wanted), self.assertRaises(ValueError):
                subject.relative_relocations(record, [rela], wanted)
        with self.assertRaises(ValueError):
            subject.relative_relocations('x' * 24, [rela], [1])
        with self.assertRaises(ValueError):
            subject.relative_relocations(
                record, [dict(rela, offset=0.0)], [1])

    def test_location_reference_aliases(self):
        raw = bytes.fromhex('488d15') + struct.pack('<i', 0)
        read = lambda addr, size: raw[:size]
        self.assertEqual(
            subject.location_reference(read, 0x1000, bytes.fromhex('488d15')),
            (0x1007, raw))
        for site, opcode in ((True, bytes.fromhex('488d15')),
                             (0x1000, bytearray.fromhex('488d15')),
                             (0x1000, '488d15')):
            with self.subTest(site=site), self.assertRaises(ValueError):
                subject.location_reference(read, site, opcode)
        with self.assertRaises(ValueError):
            subject.location_reference(
                lambda a, n: b'\x48\x8d\x15', 0x1000, bytes.fromhex('488d15'))


class LsdaIdentity(unittest.TestCase):
    RAW = bytes.fromhex('ffff010400050100')
    SEC = {'name': '.gcc_except_table', 'type': 1, 'flags': 2,
           'address': 0x2000, 'size': 8, 'offset': 0}

    def test_lsda_positive_and_aliases(self):
        rows = subject.parse_lsda(
            bytearray(self.RAW), [self.SEC],
            {'lsda': 0x2000, 'start': 0x1000, 'end': 0x1020})
        self.assertEqual(
            (rows[0]['start'], rows[0]['end'], rows[0]['landing']),
            (0x1000, 0x1005, 0x1001))
        self.assertEqual(subject.parse_lsda(b'', [], {'lsda': None}), [])
        bad_fdes = [
            {'lsda': True, 'start': 0x1000, 'end': 0x1020},
            {'lsda': 8192.0, 'start': 0x1000, 'end': 0x1020},
            {'lsda': 0x2000}, {}, [], 'x',
        ]
        for fde in bad_fdes:
            with self.subTest(fde=fde), self.assertRaises(ValueError):
                subject.parse_lsda(self.RAW, [self.SEC], fde)
        with self.assertRaises(ValueError):
            subject.parse_lsda('x' * 8, [self.SEC],
                               {'lsda': 0x2000, 'start': 0, 'end': 1})

    def test_callsite_and_copy_aliases(self):
        row = {'start': 0x100, 'end': 0x105, 'landing': 0x101, 'action': 0}
        self.assertEqual(subject.callsite_witness([row], 0x100, 5), row)
        for entry in (dict(row, landing='x'), dict(row, action=1.5),
                      dict(row, lsda=True)):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                subject.callsite_witness([entry], 0x100, 5)
        self.assertEqual(subject.map_copy(12, 10, 100, 10), 102)
        with self.assertRaises(ValueError):
            subject.map_copy(0, 0, (1 << 64) - 4, 8, 8)


class FlowAndWitnessIdentity(unittest.TestCase):
    def test_windows_flow_witnesses_constants_positive(self):
        read = window_reader()
        windows = subject.read_windows(read)
        self.assertEqual(len(windows), len(subject.WINDOWS))
        rows = subject.flow_rows(read, windows)
        self.assertEqual(len(rows), 42)
        self.assertEqual(subject.preflight_witness(read), {
            'saved_pointer_stack_offset': 0x460,
            'output_stack_offset': 0x480, 'selected_input_tag': 2,
            'sentinel': 1 << 63})
        self.assertEqual(subject.parent_result_witness(read), {
            'result_stack_offset': 0x730, 'copied_prefix_length': 0x380,
            'pointer_stack_offset': 0xab0, 'pointer_result_offset': 0x380})
        small, wide, shift, tags, _sites, markers, divisor, bucket, maximum = \
            subject.derive_constants(read)
        self.assertEqual((small, wide, shift, tags, markers, divisor,
                          bucket, maximum),
                         (251, 65536, 32, [251, 252, 253], list(range(6)),
                          60000, 525600, (1 << 64) - 1))

    def test_flow_and_reader_aliases(self):
        read = window_reader()
        windows = subject.read_windows(read)
        with self.assertRaises(ValueError):
            subject.read_windows(None)
        with self.assertRaises(ValueError):
            subject.flow_rows(read, [])
        tampered = dict(windows)
        name, addr, _raw = subject.WINDOWS[0]
        tampered[name] = (addr, b'\x00' * len(windows[name][1]))
        with self.assertRaises(ValueError):
            subject.flow_rows(read, tampered)
        short = lambda addr, size: b'\x4c'
        with self.assertRaises(ValueError):
            subject.preflight_witness(short)
        with self.assertRaises(ValueError):
            subject.derive_constants(short)


class RenderAndModelIdentity(unittest.TestCase):
    def test_tsv_and_json_identity(self):
        self.assertEqual(subject.tsv(['a', 'b'], [('x', 1)]), b'a\tb\nx\t1\n')
        for header, rows in ((['a', 'b'], [(None, True)]),
                             (['a'], [(1.5,)]), (['a'], [(float('nan'),)]),
                             (['a'], [([1],)]), ('ab', ['xy']),
                             (['a', 'a'], [(1, 2)])):
            with self.subTest(header=header, rows=rows), \
                    self.assertRaises(ValueError):
                subject.tsv(header, rows)
        self.assertEqual(subject.emit_json({'x': [1, True, None]}),
                         b'{\n  "x": [\n    1,\n    true,\n    null\n  ]\n}\n')
        for value in ({'x': float('nan')}, {'x': 1.5}, {1: (1, 2)},
                      {'x': (1, 2)}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                subject.emit_json(value)

    def test_model_parameter_identity(self):
        self.assertEqual(
            subject.unsigned_model(251, 251, 65536, 32, [251, 252, 253]).hex(),
            'fbfb00')
        for args in ((299, 300, 65536, 32, [251, 252, 253]),
                     (300, 251, 65536, 32, [251, 251, 251])):
            with self.subTest(args=args), self.assertRaises(ValueError):
                subject.unsigned_model(*args)
        maximum = (1 << 64) - 1
        self.assertEqual(subject.bucket_model(12, maximum, 13, maximum),
                         (13, 1))
        with self.assertRaises(ValueError):
            subject.bucket_model(1, 0, 1, 1 << 70)

    def test_selected_tables_are_read_whole(self):
        read = window_reader()
        subject.read_windows(read)
        duplicated = subject.WINDOWS + [subject.WINDOWS[0]]
        with patch.object(subject, 'WINDOWS', duplicated):
            with self.assertRaises(ValueError):
                subject.read_windows(read)
        aliased = [(name, True, raw) if index == 0 else (name, addr, raw)
                   for index, (name, addr, raw) in enumerate(subject.WINDOWS)]
        with patch.object(subject, 'WINDOWS', aliased):
            with self.assertRaises(ValueError):
                subject.read_windows(read)
        with patch.object(subject, 'TARGET', 'x' * 64):
            with self.assertRaises(ValueError):
                subject.verify_digest(b'x')


if __name__ == '__main__':
    unittest.main()
