# SPDX-License-Identifier: MIT
"""Validated-identity controls for tools/re010_fee_trial_115.py.

Positive controls: the committed packet (strict reader + MANIFEST), a
synthetic ELF image (section mapping, GLOB_DAT/RELATIVE relocations), the
branch/table/store decoders, and the synthetic converter/template/date/
precedence models including their documented native-width masking.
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
import re010_fee_trial_115 as subject

PACKET = ROOT / 'research' / 'work-items' / 'RE-010-start-fee-trial-115'


def synthetic_elf(rela_entries=None):
    """Minimal ELF64-LE image: .text, .rela.dyn, .dynsym, .dynstr."""
    if rela_entries is None:
        rela_entries = ((0x5000, (1 << 32) | 6, 0), (0x5008, 8, 0x1234))
    text = b'\x90' * 16 + b'hello'
    rela = b''.join(struct.pack('<QQq', *e) for e in rela_entries)
    dynsym = b'\x00' * 24 + struct.pack('<IBBHQQ', 1, 0x12, 0, 0, 0, 0)
    dynstr = b'\x00bcmp\x00'
    names = [b'', b'.text', b'.rela.dyn', b'.dynsym', b'.dynstr', b'.shstrtab']
    shstr = b'\x00'
    name_off = []
    for name in names[1:]:
        name_off.append(len(shstr))
        shstr += name + b'\x00'
    blobs = [(1, 6, 0x1000, text), (4, 3, 0x2000, rela),
             (11, 2, 0x3000, dynsym), (3, 2, 0x4000, dynstr),
             (3, 0, 0, shstr)]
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
                    4 if typ == 11 else 0, 0, 1, 0)  # .dynsym links to .dynstr
        for noff, typ, flags, addr, off, size in sections)
    return bytes(header) + body + table


class PacketIdentity(unittest.TestCase):
    def test_committed_packet_reads_strictly(self):
        files = subject.read_packet(PACKET)
        self.assertEqual(len(files), 17)
        summary = json.loads(files['summary.json'])
        self.assertEqual(summary['binary_sha256'], subject.DIGEST)
        self.assertEqual(summary['selected_fdes'], 17)
        self.assertEqual(summary['selected_windows'], 92)
        self.assertEqual(summary['ordinal'], 55)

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
            summary['selected_fdes'] = 17.0
            files['summary.json'] = (
                json.dumps(summary, indent=2, sort_keys=True) + '\n').encode()
            self.honest_manifest(files)

        def count_drift(files):
            summary = json.loads(files['summary.json'])
            summary['selected_windows'] += 1
            files['summary.json'] = (
                json.dumps(summary, indent=2, sort_keys=True) + '\n').encode()
            self.honest_manifest(files)

        def dup_key(files):
            files['summary.json'] = files['summary.json'].replace(
                b'"ordinal": 55', b'"ordinal": 55, "ordinal": 55')
            self.honest_manifest(files)

        def nan_count(files):
            files['summary.json'] = files['summary.json'].replace(
                b'"ordinal": 55', b'"ordinal": NaN')
            self.honest_manifest(files)

        def blank_tsv_line(files):
            files['branches.tsv'] += b'\n'
            self.honest_manifest(files)

        def renamed_window(files):
            files['windows.tsv'] = files['windows.tsv'].replace(
                b'delayer_sequence_field', b'delayer_sequence_fielx', 1)
            self.honest_manifest(files)

        def manifest_drift(files):
            files['branches.tsv'] += b'x'

        def extra_file(files):
            files['extra.tsv'] = b'x\n'

        def lone_readme(files):
            del files['MANIFEST.sha256']

        for mutate in (count_float, count_drift, dup_key, nan_count,
                       blank_tsv_line, renamed_window, manifest_drift,
                       extra_file, lone_readme):
            with self.subTest(mutate=mutate.__name__), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.write_packet(root, mutate)
                with self.assertRaises(ValueError):
                    subject.read_packet(root)


class SectionAndDigestIdentity(unittest.TestCase):
    SEC = {'type': 1, 'address': 0x1000, 'size': 0x100, 'offset': 0x200,
           'flags': 6}

    def test_file_offset_positive_and_aliases(self):
        self.assertEqual(subject.file_offset([self.SEC], 0x10ff, 1, True),
                         0x2ff)
        bad = [
            ([self.SEC], 0x1000, True, False),          # bool size
            ([self.SEC], 0x1000, 1, 'yes'),             # truthy executable
            ([dict(self.SEC, address=True, offset=0, size=16)], 1, 1, False),
            ([dict(self.SEC, size=256.0)], 0x1000, 1, False),
            ([dict(self.SEC, offset=-0x100)], 0x1000, 1, False),
            ([{'type': 1}], 0x1000, 1, False),          # missing fields
            ({'a': self.SEC}, 0x1000, 1, False),        # dict of sections
            ('x', 0x1000, 1, False),
            ([dict(self.SEC, extra=1)], 0x1000, 1, False),
        ]
        for args in bad:
            with self.subTest(args=args), self.assertRaises(ValueError):
                subject.file_offset(*args)

    def test_verify_digest_identity(self):
        digest = hashlib.sha256(b'ab').hexdigest()
        subject.verify_digest(bytearray(b'ab'), digest)
        for data, expected in (([97, 98], digest), ('ab', digest),
                               (b'ab', digest.upper()), (b'ab', 'x' * 64),
                               (b'ab', None)):
            with self.subTest(data=data, expected=expected), \
                    self.assertRaises(ValueError):
                subject.verify_digest(data, expected)


class ImageIdentity(unittest.TestCase):
    def make_image(self, data=None):
        if data is None:
            data = synthetic_elf()
        digest = hashlib.sha256(data).hexdigest()
        patcher = patch.object(subject, 'DIGEST', digest)
        patcher.start()
        self.addCleanup(patcher.stop)
        return subject.Image(bytearray(data)), data

    def test_synthetic_image_positive_controls(self):
        image, data = self.make_image()
        self.assertEqual(image.read(0x1010, 5, True), b'hello')
        self.assertEqual(image.expect(0x1010, b'hello', True), b'hello')
        name, index, rela_off, sym_off, name_off = image.dynamic_import(0x5000)
        self.assertEqual((name, index), ('bcmp', 1))
        addend, off, raw = image.relative_relocation(0x5008)
        self.assertEqual(addend, 0x1234)
        self.assertEqual(len(raw), 24)

    def test_image_copies_bytearray(self):
        data = synthetic_elf()
        digest = hashlib.sha256(data).hexdigest()
        with patch.object(subject, 'DIGEST', digest):
            buf = bytearray(data)
            image = subject.Image(buf)
            buf[0x40] ^= 0xff
            self.assertEqual(image.data, data)

    def test_slot_aliases_and_bad_relocations(self):
        image, _ = self.make_image()
        for slot in (True, 20480.0, '0x5000', -1):
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                image.dynamic_import(slot)
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                image.relative_relocation(slot)
        dup = synthetic_elf(((0x5000, 8, 1), (0x5000, 8, 2)))
        with patch.object(subject, 'DIGEST',
                          hashlib.sha256(dup).hexdigest()), \
                self.assertRaisesRegex(ValueError, 'duplicate'):
            subject.Image(dup)

    def test_build_rejects_tampered_identity(self):
        image, _ = self.make_image()
        with self.assertRaises(ValueError):
            subject.build(object())
        image.secs = [dict(s, size=s['size'] + 8)
                      if s['name'] == '.text' else s for s in image.secs]
        with self.assertRaisesRegex(ValueError, 'sections do not describe'):
            subject.build(image)

    def test_constants_are_one_identity(self):
        image, _ = self.make_image()
        dup = subject.WINDOWS + (subject.WINDOWS[0],)
        with patch.object(subject, 'WINDOWS', dup), \
                self.assertRaisesRegex(ValueError, 'not unique'):
            subject.build(image)
        inverted = (('x_window', 0x2000, 0x1000),) + subject.WINDOWS[1:]
        with patch.object(subject, 'WINDOWS', inverted), \
                self.assertRaisesRegex(ValueError, 'inverted'):
            subject.build(image)
        aliased = (('x_func', True),) + subject.FUNCTIONS[1:]
        with patch.object(subject, 'FUNCTIONS', aliased), \
                self.assertRaises(ValueError):
            subject.build(image)


class DecoderIdentity(unittest.TestCase):
    def test_branch_call_rip_identity(self):
        self.assertEqual(subject.branch(b'\xeb\xfe', 0x1234),
                         ('jmp', 2, 0x1234))
        self.assertEqual(
            subject.rel_call(bytearray(b'\xe8\x00\x00\x00\x00'), 0x1000),
            0x1005)
        self.assertEqual(
            subject.rip_target(b'\xff\x15\x00\x00\x00\x00', 0x1000, b'\xff\x15'),
            0x1006)
        bad = [
            lambda: subject.branch([0xeb, 0xfe], 0x1000),
            lambda: subject.branch(b'\xeb\xfe', 4096.0),
            lambda: subject.branch(b'\xeb\xfe', True),
            lambda: subject.branch(b'\xeb\x80', 0),       # target wraps
            lambda: subject.rel_call(b'\xe8\x00\x00\x00\x00', 4096.5),
            lambda: subject.rip_target(b'\xff\x15\x00\x00\x00\x00', 0x1000,
                                       [0xff, 0x15]),
            lambda: subject.rip_target(b'\xff\x15\x00\x00\x00\x00', 0x1000,
                                       'ab'),
            lambda: subject.rip_target(b'\x00\x00\x00\x00', 0x1000, b''),
        ]
        for fn in bad:
            with self.assertRaises(ValueError):
                fn()

    def test_table_entry_identity(self):
        class Table:
            def read(self, va, size):
                return struct.pack('<i', -16)
        self.assertEqual(subject.table_entry(Table(), 0x1000, 1, 2)[:2],
                         (0x1004, 0xff0))

        class Short:
            def read(self, va, size):
                return b'\x00\x00'
        for args in ((Table(), 0x1000, True, 2), (Table(), 0x1000, 1.0, 2),
                     (Table(), 4096.0, 1, 2), (Table(), 0x1000, 1, 2.5),
                     (Short(), 0x1000, 1, 2)):
            with self.subTest(args=args[1:]), self.assertRaises(ValueError):
                subject.table_entry(*args)

    def test_store_load_copy_identity(self):
        self.assertEqual(subject.decoded_store(bytes.fromhex('894870')),
                         (0x70, 4, 3, None))
        self.assertEqual(
            subject.decoded_stack_load(bytes.fromhex('8b4c2410')),
            (0x10, 4, 4))
        self.assertEqual(
            subject.state_copy(bytes.fromhex('0f10842448080000'),
                               bytes.fromhex('0f1183a0250000')),
            (0x848, 0x25a0, 16))
        for fn in (lambda: subject.decoded_store([0x89, 0x48, 0x10]),
                   lambda: subject.decoded_stack_load('8b4c2410'),
                   lambda: subject.state_copy([0] * 8, [0] * 7)):
            with self.assertRaises(ValueError):
                fn()


class ModelIdentity(unittest.TestCase):
    def test_conversion_identity(self):
        ok = [0x1a2] * 4
        self.assertEqual(
            subject.selected_conversion_path([100] * 4, ok, [True] * 4),
            ('success', None, 0x1a2))
        # Documented qword length read is preserved.
        self.assertEqual(
            subject.selected_conversion_path(
                [0, (1 << 64) + 100, 0, 0], ok, [True] * 4),
            ('success', None, 0x1a2))
        bad = [([0] * 4, [418.0] * 4, [True] * 4),
               ([0] * 4, ok, ['yes'] * 4),
               ([0] * 4, ok, [1] * 4),
               ({0: 0, 1: 0, 2: 0, 3: 0}, ok, [True] * 4),
               ([0] * 4, [0x1a2, 0x1a2, 0x1a2, 1 << 20], [True] * 4)]
        for args in bad:
            with self.subTest(args=args), self.assertRaises(ValueError):
                subject.selected_conversion_path(*args)

    def test_template_identity(self):
        self.assertEqual(
            subject.supports_template((1.0, 2.0, 3.0, 4.0),
                                      [(2.0, 1.0, 4.0, 3.0)], []),
            'exact')
        # NaN lanes stay unordered; infinities compare as f64 values.
        self.assertEqual(
            subject.supports_template(
                (float('nan'), 2.0, 3.0, 4.0),
                [(2.0, float('nan'), 4.0, 3.0)], [float('nan')]),
            'reject')
        bad = [((True, 2.0, 3.0, 4.0), [(2.0, True, 4.0, 3.0)], []),
               ((1, 2, 3, 4), [(2, 1, 4, 3)], []),
               (('a', 'b', 'c', 'd'), [('b', 'a', 'd', 'c')], []),
               ((1.0, 2.0, 3.0, 4.0), ['bad!'], []),
               ({0: 1.0, 1: 2.0, 2: 3.0, 3: 4.0},
                [(2.0, 1.0, 4.0, 3.0)], []),
               ((1.0, 2.0, 1.0, 4.0), [(2.0, 9.0, 4.0, 9.0)], [1])]
        for args in bad:
            with self.subTest(args=args), self.assertRaises(ValueError):
                subject.supports_template(*args)

    def gate(self, **kw):
        data = dict(flag=0, active=False, conversion_word=0x1a2,
                    accepted=True, prior_date=0, adjusted_90=0, now_date=10,
                    adjusted_14=20, improves=True)
        data.update(kw)
        return subject.selected_precedence(**data)

    def test_precedence_identity(self):
        self.assertEqual(self.gate(), ('word', 0x1a2))
        # Documented dword-zero semantics are preserved.
        self.assertEqual(self.gate(prior_date=1, adjusted_90=1 << 32),
                         ('panic90', None))
        self.assertEqual(self.gate(flag=257), ('word', 0x14d))
        for kw in (dict(active='yes'), dict(conversion_word=418.0),
                   dict(now_date='x'), dict(improves=1),
                   dict(flag=1, prior_date='x'),
                   dict(conversion_word=1 << 20)):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.gate(**kw)

    def test_native_width_reads_preserved(self):
        self.assertEqual(subject.signed32(1 << 32), 0)
        self.assertEqual(subject.signed32(-1), -1)
        packed = (2024 << 13) | (1 << 4)
        self.assertEqual(
            subject.date_fast_path(packed + (1 << 32), 14 + (1 << 32)),
            (2024 << 13) | (15 << 4))
        for fn in (lambda: subject.signed32(True),
                   lambda: subject.date_fast_path(1.0, 0)):
            with self.assertRaises(ValueError):
                fn()

    def test_tsv_identity(self):
        self.assertEqual(subject.tsv([['a', 1], ['b', '']]), b'a\t1\nb\t\n')
        for rows in ([['a', None]], [['a', True]], [['a', 1.5]],
                     [['a', float('nan')]], [['a', []]], [['a\tb']],
                     ['ab', 'cd'], 'ab'):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                subject.tsv(rows)

    def test_main_cli_shape(self):
        with self.assertRaises(SystemExit):
            subject.main([])
        with self.assertRaises(SystemExit):
            subject.main(['--out', 'x', '--check', 'y'])


if __name__ == '__main__':
    unittest.main()
