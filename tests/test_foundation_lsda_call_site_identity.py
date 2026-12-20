'''Identity controls for the LSDA call-site checker.

Synthetic ELF/CIE/FDE/LSDA fixtures are the positive controls; every
malformed spelling below was accepted by the previous ad-hoc readers.
The pinned target is never executed or copied.
'''

import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools import foundation_lsda_call_site as lsda  # noqa: E402

PACKET = os.path.join(
    ROOT, 'research', 'work-items', 'RE-001-node115-lsda-call-site')
EH_VA = 0xCA6ED8
GCC_VA = 0x16C2C0
# The recorded selected LSDA: header ffff0115 plus its 21-byte table.
LSDA_BYTES = bytes.fromhex(
    'ffff0115' + '22098d04002bd0030000fb03108d04008b041d0000')


def make_elf(machine=62, e_type=3, osabi=0, text_type=1, text_flags=0x6,
             gcc_flags=0x2, duplicate_text=False):
    names = b'\x00.text\x00.eh_frame\x00.gcc_except_table\x00.shstrtab\x00'
    off = {name: names.index(name.encode()) for name in
           ('.text', '.eh_frame', '.gcc_except_table', '.shstrtab')}
    strtab_off = 64 + 64 * 5
    data = bytearray(strtab_off + len(names))
    data[:16] = b'\x7fELF\x02\x01\x01' + bytes([osabi]) + bytes(8)
    struct.pack_into('<HHI', data, 16, e_type, machine, 1)
    struct.pack_into('<Q', data, 0x28, 64)
    struct.pack_into('<HHHHHH', data, 52, 64, 56, 0, 64, 5, 4)
    data[strtab_off:strtab_off + len(names)] = names
    sections = [
        (off['.text'], text_type, text_flags, 0x1419300, 0x1418300, 0x1000, 16),
        (off['.eh_frame'], 1, 0x2, EH_VA, EH_VA, 0x1000, 8),
        (off['.gcc_except_table'] if not duplicate_text else off['.text'],
         1, gcc_flags, GCC_VA, GCC_VA, 0x1000, 8),
        (off['.shstrtab'], 3, 0, 0, strtab_off, len(names), 1),
    ]
    # Extents must lie inside the file for the attested sections; shrink
    # the synthetic image claim by pointing them at the header page is not
    # page-congruent, so pad the file instead.
    data.extend(bytes(0x1419300 - len(data)))
    for index, (name_off, sh_type, flags, va, offset, size, align) in \
            enumerate(sections, 1):
        struct.pack_into('<IIQQQQIIQQ', data, 64 + index * 64,
                         name_off, sh_type, flags, va, offset, size,
                         0, 0, align, 0)
    return bytes(data)


def cie_record(augmentation=b'zPLR', version=1, code_align=b'\x01',
               data_align=b'\x78', aug_data=None):
    if aug_data is None:
        # P: indirect pcrel sdata4 personality; L/R: pcrel sdata4.
        aug_data = bytes([0x9B]) + struct.pack('<i', 0x100) + bytes([0x1B, 0x1B])
    body = bytes([version]) + augmentation + b'\x00' + code_align + \
        data_align + bytes([16])
    if augmentation.startswith(b'z'):
        body += bytes([len(aug_data)]) + aug_data
    body += bytes(4)  # instructions/padding
    length = 4 + len(body)
    length += (-length) % 4
    record = struct.pack('<I', length) + struct.pack('<I', 0) + body
    return record + bytes(4 + length - len(record))


def fde_record(cie_len, entry=0x14193F0, span=552, lsda_va=GCC_VA,
               aug_len=4):
    # Field offsets inside the .eh_frame blob: CIE, then this record's
    # length(4) + cie_pointer(4) + entry(4) + range(4) + aug_len(1).
    entry_field = EH_VA + cie_len + 8
    lsda_field = EH_VA + cie_len + 8 + 4 + 4 + 1
    body = struct.pack('<i', entry - entry_field) + \
        struct.pack('<i', span) + bytes([aug_len]) + \
        struct.pack('<i', lsda_va - lsda_field)
    length = 4 + len(body)
    length += (-length) % 4
    record = struct.pack('<I', length) + \
        struct.pack('<I', cie_len + 4) + body
    return record + bytes(4 + length - len(record))


class IdentityTest(unittest.TestCase):

    def test_elf_identity_positive_and_negative(self):
        sections = lsda.parse_sections(make_elf())
        self.assertEqual([s['name'] for s in sections],
                         ['', '.text', '.eh_frame', '.gcc_except_table',
                          '.shstrtab'])
        for kwargs in ({'machine': 0x28}, {'e_type': 1}, {'osabi': 3},
                       {'text_type': 8}, {'text_flags': 0x3},
                       {'gcc_flags': 0x6}, {'duplicate_text': True}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    lsda.parse_sections(make_elf(**kwargs))

    def test_real_binary_section_control(self):
        with open('/bin/ls', 'rb') as handle:
            sections = lsda.parse_sections(handle.read())
        names = [s['name'] for s in sections]
        self.assertIn('.text', names)
        self.assertIn('.eh_frame', names)

    def test_leb_and_encoded_identity(self):
        self.assertEqual(lsda.read_uleb(b'\x81\x01', 0), (129, 2))
        self.assertEqual(lsda.read_sleb(b'\x78', 0), (-8, 1))
        for blob, reader in ((b'\x81\x80\x80\x00', lsda.read_uleb),
                             (b'\xff\x7f', lsda.read_sleb),
                             (b'\x80' * 11, lsda.read_uleb)):
            with self.assertRaises(ValueError):
                reader(blob, 0)
        value, _pos, indirect = lsda.read_encoded(
            struct.pack('<i', -4), 0, 0x1B, 0x1000)
        self.assertEqual((value, indirect), (0xFFC, False))
        for encoding in (0x3B, 0x4B, 0x2B):  # datarel/funcrel/textrel
            with self.assertRaises(ValueError):
                lsda.read_encoded(struct.pack('<i', 1), 0, encoding, 0x1000)
        with self.assertRaises(ValueError):  # absolute negative pointer
            lsda.read_encoded(struct.pack('<i', -4), 0, 0x0B, 0)

    def test_cie_identity(self):
        record = cie_record()
        cies, fdes = lsda.walk_eh_frame(record, EH_VA)
        cie = cies[0]
        self.assertEqual(cie['augmentation'], 'zPLR')
        self.assertEqual(cie['fde_encoding'], 0x1B)
        self.assertEqual(cie['lsda_encoding'], 0x1B)
        self.assertTrue(cie['personality']['indirect'])
        self.assertEqual(fdes, [])
        bad = [
            cie_record(version=99),
            cie_record(augmentation=b'zRR', aug_data=bytes([0x1B, 0x1B])),
            cie_record(augmentation=b'Q'),
            cie_record(code_align=b'\x00'),
            cie_record(data_align=b'\x00'),
            # Augmentation length claims bytes the record does not hold
            # for the declared markers (extra trailing aug byte).
            cie_record(aug_data=bytes([0x9B]) + struct.pack('<i', 0x100)
                       + bytes([0x1B, 0x1B, 0x1B])),
            # Indirect FDE encoding.
            cie_record(aug_data=bytes([0x9B]) + struct.pack('<i', 0x100)
                       + bytes([0x1B, 0x9B])),
        ]
        for blob in bad:
            with self.assertRaises(ValueError):
                lsda.walk_eh_frame(blob, EH_VA)

    def test_fde_and_stream_identity(self):
        cie = cie_record()
        stream = cie + fde_record(len(cie)) + struct.pack('<I', 0)
        cies, fdes = lsda.walk_eh_frame(stream, EH_VA)
        self.assertEqual(len(cies), 1)
        self.assertEqual(len(fdes), 1)
        self.assertEqual(fdes[0]['entry'], 0x14193F0)
        self.assertEqual(fdes[0]['range'], 552)
        self.assertEqual(fdes[0]['end'], 0x1419618)
        self.assertEqual(fdes[0]['lsda']['value'], GCC_VA)
        bad_streams = [
            cie + fde_record(len(cie), span=-4),
            cie + fde_record(len(cie), span=0),
            cie + fde_record(len(cie), aug_len=2),
            cie + fde_record(len(cie), aug_len=8),
            stream + b'JUNK',                     # garbage after terminator
            cie + b'XY',                          # trailing bytes
            struct.pack('<I', 0xFFFFFFFF) + struct.pack('<Q', 12) + cie[8:],
        ]
        for blob in bad_streams:
            with self.assertRaises(ValueError):
                lsda.walk_eh_frame(blob, EH_VA)

    def test_lsda_recorded_table_positive(self):
        record = lsda.decode_lsda(LSDA_BYTES, GCC_VA, GCC_VA)
        header = record['header']
        self.assertEqual(header['lpstart_encoding'], 0xFF)
        self.assertEqual(header['ttype_encoding'], 0xFF)
        self.assertEqual(header['call_site_encoding'], 1)
        self.assertEqual(header['call_site_table_length'], 21)
        self.assertEqual(len(record['call_sites']), 4)
        self.assertEqual(
            [(s['start_offset'], s['byte_length']) for s in record['call_sites']],
            [(34, 9), (43, 464), (507, 16), (523, 29)])
        self.assertEqual(sum(s['byte_length'] for s in record['call_sites']),
                         518)

    def test_lsda_identity_negative(self):
        bad = [
            bytes([0xFF, 0xFF, 0xFF, 0x00]),                 # omit call-site
            bytes([0xFF, 0xFF, 0x81, 0x04, 1, 1, 1, 0]),     # indirect
            bytes([0xFF, 0xFF, 0x0B, 13]) + struct.pack('<iii', -1, -2, -3)
            + b'\x00',                                       # signed sites
            bytes([0xFF, 0xFF, 0x01, 0x84, 0x80, 0x00,
                   1, 1, 1, 0]),                             # overlong length
            bytes([0xB3]) + struct.pack('<I', 1)
            + bytes([0xFF, 0x01, 0x04, 1, 1, 1, 0]),         # indirect/datarel LPStart
            bytes([0xFF, 0xFF, 0x01, 0x08, 10, 5, 1, 0,
                   12, 5, 1, 0]),                            # overlapping sites
            bytes([0xFF, 0xFF, 0x01, 0x04, 10, 0, 1, 0]),    # zero-length site
            bytes([0xFF]),                                   # truncated header
            bytes([0xFF, 0xFF, 0x01, 0x7F, 1, 1, 1, 0]),     # table overrun
        ]
        for blob in bad:
            with self.assertRaises(ValueError):
                lsda.decode_lsda(blob, GCC_VA, GCC_VA)

    def test_compare_recorded_is_type_exact(self):
        self.assertEqual(lsda.compare_recorded({'a': 552}, {'a': 552}), [])
        self.assertTrue(lsda.compare_recorded({'a': 552.0}, {'a': 552}))
        self.assertTrue(lsda.compare_recorded({'a': True}, {'a': 1}))
        self.assertTrue(lsda.compare_recorded({'a': '552'}, {'a': 552}))

    def test_packet_strict_json_and_manifest(self):
        if not os.path.isfile(os.path.join(PACKET, 'evidence.json')):
            self.skipTest('saved packet is absent')
        evidence = lsda._load_evidence(os.path.join(PACKET, 'evidence.json'))
        self.assertEqual(evidence['derived']['fde']['range'], 552)
        self.assertEqual(lsda._verify_manifest(PACKET), [])
        with tempfile.TemporaryDirectory() as work:
            for name in ('README.md', 'evidence.json', 'MANIFEST.sha256'):
                with open(os.path.join(PACKET, name), 'rb') as handle:
                    blob = handle.read()
                with open(os.path.join(work, name), 'wb') as handle:
                    handle.write(blob)
            # Tamper evidence: float-aliased range + duplicate key spellings
            # and a stale manifest digest must all be caught.
            with open(os.path.join(work, 'evidence.json'), 'r',
                      encoding='utf-8') as handle:
                text = handle.read()
            tampered = text.replace('"range": 552', '"range": 552.0')
            self.assertNotEqual(tampered, text)
            with open(os.path.join(work, 'evidence.json'), 'w',
                      encoding='utf-8') as handle:
                handle.write(tampered)
            self.assertTrue(lsda._verify_manifest(work))
            loaded = lsda._load_evidence(os.path.join(work, 'evidence.json'))
            self.assertTrue(lsda.compare_recorded(
                loaded['derived'], evidence['derived']))
            dup = '{"task": "x", "task": "y"}'
            with open(os.path.join(work, 'evidence.json'), 'w',
                      encoding='utf-8') as handle:
                handle.write(dup)
            with self.assertRaises(ValueError):
                lsda._load_evidence(os.path.join(work, 'evidence.json'))
            extra = dict(evidence)
            extra['surprise'] = 1
            with open(os.path.join(work, 'evidence.json'), 'w',
                      encoding='utf-8') as handle:
                json.dump(extra, handle)
            with self.assertRaises(ValueError):
                lsda._load_evidence(os.path.join(work, 'evidence.json'))

    def test_negative_controls_discriminate(self):
        cie = cie_record()
        stream = cie + fde_record(len(cie))
        record = lsda.decode_lsda(LSDA_BYTES, GCC_VA, GCC_VA)
        controls = lsda.negative_controls(
            stream, EH_VA, LSDA_BYTES, GCC_VA, GCC_VA, record)
        self.assertEqual([c['outcome'] for c in controls], ['rejected'] * 4)


if __name__ == '__main__':
    unittest.main()
