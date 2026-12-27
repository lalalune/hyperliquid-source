"""Regression tests: corrupted ELF structure must be rejected, not accepted
via a wrong-type section mapping or crash extract() with KeyError /
StopIteration instead of the ValueError every other structural check raises.
"""
import struct
import sys
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import node115_wrapped_key56_search as n


def section(name, typ, flags, address=0x1000, offset=0, size=16):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': address, 'offset': offset, 'size': size}


class ReaderMappingTests(unittest.TestCase):
    def read_via(self, sec):
        with mock.patch.object(n, 'sections', lambda data: [sec]):
            _, _, read = n.reader(b'A' * 16)
            return read(0x1000, 4)

    def test_alloc_progbits_mapping_still_reads(self):
        self.assertEqual(self.read_via(section('.rodata', 1, 2)), b'AAAA')
        self.assertEqual(self.read_via(section('.text', 1, 6)), b'AAAA')
        self.assertEqual(self.read_via(section('.data.rel.ro', 1, 3)), b'AAAA')

    def test_wrong_type_or_nonalloc_section_is_not_a_mapping(self):
        # SHT_STRTAB, SHT_RELA, SHT_NULL and a non-alloc PROGBITS section
        # claiming the VA must not supply the bytes read for that address.
        for sec in (section('.rodata', 3, 2), section('.rodata', 4, 2),
                    section('.rodata', 0, 0), section('.rodata', 1, 0),
                    section('.rodata', 8, 3)):
            with self.assertRaisesRegex(ValueError, 'ambiguous or absent'):
                self.read_via(sec)


def run_extract(lea_bytes=None, include_rela=True, include_source_owner=True):
    """Drive extract() over a synthetic structure passing every check up to
    the source-owner / Location-reference / relocation-section checks."""
    if lea_bytes is None:
        disp = n.LOCATION - (n.SOURCE_LEA + 7)
        lea_bytes = b'\x48\x8d\x35' + struct.pack('<i', disp)
    ss = [section('.text', 1, 6, n.TEXT_START, 0, n.TEXT_END - n.TEXT_START)]
    if include_rela:
        ss.append(section('.rela.dyn', 4, 2, 0, 0, 24))

    def read(va, size):
        if va == n.FDE['fde']:
            return bytes.fromhex(n.FDE_HEX)[:size]
        if va == n.FDE['cie']:
            return bytes.fromhex(n.CIE_HEX)[:size]
        if va == n.END:
            return b'\xcc' * size
        if va == n.SOURCE_LEA:
            return lea_bytes.ljust(size, b'\x90')[:size]
        if va == n.LOCATION:
            return struct.pack('<QQII', 0, len(n.SOURCE_PATH), 231, 9)[:size]
        if va == 0x44e7fd:
            return n.SOURCE_PATH[:size]
        if va - 5 in n.CALL_SITES:
            return b'\xa8\x01\x00'[:size]
        return b'\x00' * size

    fdes = [dict(n.FDE),
            {'fde': 1, 'cie': n.FDE['cie'], 'start': 0x4551930,
             'end': 0x4551940, 'lsda': None}]
    for site in n.CALL_SITES:
        if site == n.CALL_SITES[0] and include_source_owner:
            start, end = n.SOURCE_OWNER, 0x368b400
        elif site == n.CALL_SITES[0]:
            start, end = n.SOURCE_OWNER - 0x100, 0x368b400
        else:
            start, end = site - 0x10, site + 0x20
        fdes.append({'fde': 2, 'cie': n.FDE['cie'], 'start': start,
                     'end': end, 'lsda': None})
    data = bytearray(64)
    struct.pack_into('<QQq', data, 0, n.LOCATION, 8, 0x44e7fd)
    calls = [{'va': site, 'op': 'call'} for site in n.CALL_SITES]
    with mock.patch.object(n, 'reader', lambda d: (ss, lambda va, size: 0, read)), \
            mock.patch.object(n, 'eh_frame_records',
                              lambda d, s: ({n.FDE['cie']: {}}, fdes)), \
            mock.patch.object(n, 'bind_body', lambda body: []), \
            mock.patch.object(n, 'parameters', lambda rows: dict(n.PARAMETERS)), \
            mock.patch.object(n, 'scan_rel32', lambda d, t, dest: calls), \
            mock.patch.object(n, 'fixtures', lambda: []):
        return n.extract(bytes(data))


class ExtractRejectionTests(unittest.TestCase):
    def test_synthetic_valid_structure_extracts(self):
        record = run_extract()
        self.assertEqual(record['source_association']['path'],
                         n.SOURCE_PATH.decode('ascii'))

    def test_non_rip_location_lea_rejected_with_value_error(self):
        # lea rsi, [rax] (ModRM 0x35 -> 0x30) followed by bytes that
        # decode cleanly: the LEA has no RIP target, and this used to
        # raise KeyError: 'target' instead of rejecting the reference.
        with self.assertRaisesRegex(ValueError, 'Location reference'):
            run_extract(lea_bytes=b'\x48\x8d\x30\x31\xc0\x31\xc0')

    def test_missing_rela_dyn_rejected_with_value_error(self):
        with self.assertRaisesRegex(ValueError, 'invalid relocation section'):
            run_extract(include_rela=False)

    def test_missing_source_owner_rejected_with_value_error(self):
        with self.assertRaisesRegex(ValueError, 'source owner changed'):
            run_extract(include_source_owner=False)


if __name__ == '__main__':
    unittest.main()
