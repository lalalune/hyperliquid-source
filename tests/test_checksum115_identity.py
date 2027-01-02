"""Validated identity reader for the node #115 checksum dispatcher.

Positive controls: the committed packet read strictly (canonical JSON,
TSV rows and the 2400-case aggregate recomputed, MANIFEST digests), the
published check values, and the bytearray image shape the existing test
file passes.  Every malformed spelling below was accepted by the old
readers (probed first) or raised a bare KeyError/TypeError/IndexError/
struct.error instead of a ValueError.
"""
import hashlib
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import checksum115 as m  # noqa: E402

PACKET = (Path(__file__).resolve().parents[1]
          / 'research/work-items/re-002-node115-checksum-115')


def section(name='.text', address=0x1000, size=0x100, offset=0x200, typ=1):
    return {'name': name, 'type': typ, 'flags': 2, 'address': address,
            'offset': offset, 'size': size}


class PacketIdentityTests(unittest.TestCase):
    def test_committed_packet_validates_strictly(self):
        result, records = m.read_packet(PACKET)
        self.assertEqual(result['cases']['count'], 2400)
        self.assertEqual(result['cases']['aggregate_sha256'],
                         '60328b51e92acd9aca52afea99709d090534f8109'
                         'ec172dd371d2dd066fd9647')
        self.assertEqual(len(records['records']), 24)
        manifest = (PACKET / 'MANIFEST.sha256').read_text()
        for name in ('windows.tsv', 'cases.tsv', 'result.json',
                     'records.json'):
            digest = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertIn(f'{digest}  {name}', manifest)

    def tampered(self, name, transform):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        dest = Path(tmp) / 'packet'
        shutil.copytree(PACKET, dest)
        path = dest / name
        path.write_bytes(transform(path.read_bytes()))
        # Keep the manifest honest so the reader itself must reject it.
        manifest = []
        for line in (dest / 'MANIFEST.sha256').read_text().splitlines():
            digest, _, entry = line.partition('  ')
            if entry == name:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            manifest.append(f'{digest}  {entry}')
        (dest / 'MANIFEST.sha256').write_text('\n'.join(manifest) + '\n')
        with self.assertRaises(ValueError):
            m.read_packet(dest)
        return dest

    def test_packet_tamper_controls(self):
        self.tampered('result.json',
                      lambda b: b.replace(b'"count": 2400',
                                          b'"count": 2400.0'))
        self.tampered('result.json',
                      lambda b: b.replace(b'"count": 2400', b'"count": true'))
        self.tampered('result.json', lambda b: b + b'\n')
        self.tampered('result.json',
                      lambda b: b.replace(b'"seed": 20261109',
                                          b'"seed": 20261109, "seed": 1'))
        self.tampered('result.json',
                      lambda b: b.replace(b'60328b51', b'60328B51'))
        self.tampered('records.json',
                      lambda b: b.replace(b'"count": 2400',
                                          b'"count": 2401'))
        self.tampered('windows.tsv',
                      lambda b: b.replace(b'entry_dispatch', b'xxhash_arm  '))
        self.tampered('cases.tsv',
                      lambda b: b.replace(b'0xa282ead8', b'0xa282ead9'))

    def test_check_packet_never_writes(self):
        before = {name: (PACKET / name).read_bytes()
                  for name in ('windows.tsv', 'cases.tsv', 'result.json',
                               'records.json')}
        with self.assertRaises(ValueError):
            m.check_packet(b'not the pinned binary', PACKET)
        for name, raw in before.items():
            self.assertEqual((PACKET / name).read_bytes(), raw)

    def test_generate_rejects_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'packet'
            dest.mkdir()
            (dest / 'result.json').write_text('committed\n')
            with self.assertRaises(ValueError):
                m.generate(b'not the pinned binary', dest)
            with self.assertRaises(ValueError):
                m.generate(b'x', dest, count=-5)
            with self.assertRaises(ValueError):
                m.generate(b'x', str(dest))
            self.assertEqual((dest / 'result.json').read_text(),
                             'committed\n')
            self.assertEqual(sorted(p.name for p in sorted(dest.iterdir())),
                             ['result.json'])


class DispatchIdentityTests(unittest.TestCase):
    def test_check_values_and_bytearray_data(self):
        self.assertEqual(m.compute_checksum(1, b'123456789'), 0xC78AB0E5)
        self.assertEqual(m.compute_checksum(1, bytearray(b'123456789')),
                         0xC78AB0E5)
        self.assertEqual(m.compute_checksum(2, b'a'), 0x550D7456)
        self.assertEqual(m.compute_checksum(3, b'a'), 0xA98C6E5B)
        self.assertEqual(m.compute_checksum(4, b'abc'), 0xBC378FB7)
        self.assertEqual(m.compute_checksum(0, b'abc'), 0)
        self.assertEqual(m.compute_checksum(255, b'abc'), 0)

    def test_type_and_data_spellings_rejected(self):
        for bad in (True, 1.0, '1', -1, 256, None):
            with self.assertRaises(ValueError):
                m.compute_checksum(bad, b'abc')
            with self.assertRaises(ValueError):
                m.compute_checksum_reference(bad, b'abc', m.build_table())
        for bad in ([97, 98], 'abc', memoryview(b'abc'), None, 3):
            with self.assertRaises(ValueError):
                m.compute_checksum(2, bad)
        with self.assertRaises(ValueError):
            m.compute_checksum(4, memoryview(b'x' * 18))

    def test_type4_dispatch_exceeds_the_short_sample(self):
        with self.assertRaises(ValueError):
            m.xxh3_64_short(b'x' * 17)
        self.assertEqual(m.compute_checksum(4, b'x' * 18), 0x169297a9)

    def test_type4_payload_cutovers(self):
        # Independent libxxhash 0.8.4 values. The lengths include the trailer byte.
        expected = {
            17: 0xbb0255a9,
            18: 0x3dfe20fe,
            33: 0x258c45e6,
            34: 0xb8b0f4f9,
            65: 0xa8a77913,
            66: 0xebc7224e,
            97: 0xe9433051,
            98: 0x7942dc4c,
            129: 0xcb53513d,
            130: 0xb67b907d,
            241: 0xb8980d6b,
            242: 0x2769d289,
            1025: 0x81ab23bb,
            1026: 0xb059c6f1,
            2049: 0x1b15e426,
            2050: 0xb0999c3e,
            65537: 0x1fd8bffb,
        }
        table = m.build_table()
        for length, want in expected.items():
            with self.subTest(length=length):
                raw = bytes((7 * i + length) & 255 for i in range(length))
                self.assertEqual(m.compute_checksum(4, raw), want)
                self.assertEqual(m.compute_checksum_reference(4, raw, table), want)

    def test_type4_reference_does_not_call_dispatch_helper(self):
        from unittest.mock import patch
        with patch.object(m, '_type4_payload', side_effect=AssertionError):
            self.assertEqual(m.compute_checksum_reference(4, b'x' * 18, m.build_table()),
                             0x169297a9)

    def test_word_and_seed_spellings_rejected(self):
        for fn in (m.mask, m.mask_via_sub, m.bswap64, m.step):
            for bad in (True, -1, 1.5, '1'):
                with self.assertRaises(ValueError):
                    fn(bad)
        with self.assertRaises(ValueError):
            m.mask(1 << 32)
        self.assertEqual(m.rol32(1, 0), 1)
        for bad in (32, -1, True, 1.0):
            with self.assertRaises(ValueError):
                m.rol32(1, bad)
            with self.assertRaises(ValueError):
                m.ror64(1, bad if bad != 32 else 64)
        for bad in (True, -1, 1 << 32, 1.0):
            with self.assertRaises(ValueError):
                m.xxh32_oneshot(b'a', bad)
            with self.assertRaises(ValueError):
                m.XXH32State(bad)
        for bad in (True, -1, 1 << 64, 1.0):
            with self.assertRaises(ValueError):
                m.xxh64_oneshot(b'a', bad)
            with self.assertRaises(ValueError):
                m.XXH64State(bad)
        with self.assertRaises(ValueError):
            m.extend_bitwise(-1, b'a')
        with self.assertRaises(ValueError):
            m.xxh3_64_short([97])

    def test_table_must_be_canonical(self):
        table = m.build_table()
        self.assertEqual(m.extend_table(0, b'123456789', table), 0xE3069283)
        wrong = list(table)
        wrong[1] ^= 1
        for bad in ([0] * 10, [0.0] * 256, wrong, 'table', None):
            with self.assertRaises(ValueError):
                m.extend_table(0, b'a', bad)
            with self.assertRaises(ValueError):
                m.run_cases([(2, b'a')], bad)

    def test_streaming_state_identity(self):
        for cls, oneshot in ((m.XXH32State, m.xxh32_oneshot),
                             (m.XXH64State, m.xxh64_oneshot)):
            state = cls(0)
            state.update(bytearray(b'abc'))
            state.update(b'd' * 40)
            self.assertEqual(state.digest(), oneshot(b'abc' + b'd' * 40, 0))
            with self.assertRaises(ValueError):
                state.update([97])
            state.memsize = True
            with self.assertRaises(ValueError):
                state.digest()


class SectionIdentityTests(unittest.TestCase):
    def test_file_offset_positive_and_ambiguous(self):
        secs = {'.text': section()}
        self.assertEqual(m.file_offset(secs, 0x1010, 4), 0x210)
        overlap = {'.text': section(),
                   '.rodata': section('.rodata', 0x1080, 0x100, 0x400)}
        with self.assertRaises(ValueError):
            m.file_offset(overlap, 0x1090, 4)
        same = {'.text': section(),
                '.alias': section('.alias', 0x1000, 0x100, 0x200)}
        self.assertEqual(m.file_offset(same, 0x1010, 4), 0x210)
        nobits = {'.bss': section('.bss', 0x1000, 0x100, 0x200, typ=8)}
        with self.assertRaises(ValueError):
            m.file_offset(nobits, 0x1010, 4)

    def test_file_offset_spellings_rejected(self):
        secs = {'.text': section()}
        for va, size in ((4096.0, 4), (True, 4), (0x1000, -1),
                         (0x1000, 0), (0x1000, True), (-1, 4)):
            with self.assertRaises(ValueError):
                m.file_offset(secs, va, size)
        bad = {'.text': section()}
        bad['.text']['address'] = 4096.0
        with self.assertRaises(ValueError):
            m.file_offset(bad, 0x1000, 4)
        bad = {'.other': section()}
        with self.assertRaises(ValueError):
            m.file_offset(bad, 0x1000, 4)

    def test_truncated_image_rejected_not_hashed(self):
        data = bytes(0x600)
        secs = {'.text': section(offset=0x550)}
        with self.assertRaises(ValueError):
            m.body_hash(data, secs, 0x1000, 0x1100)
        with self.assertRaises(ValueError):
            m.mask_sub_sites(data, {'.text': section(size=0x10000,
                                                     offset=0)})
        with self.assertRaises(ValueError):
            m.mask_sub_sites(data, {})
        # Positive control: the needle is found at its virtual address.
        blob = bytearray(0x600)
        struct.pack_into('<I', blob, 0x210, m.MASK_SUB_IMMEDIATE)
        self.assertEqual(m.mask_sub_sites(bytes(blob),
                                          {'.text': section()}), [0x1010])

    def test_fde_stream_identity(self):
        records = [{'start': 0x1000, 'end': 0x1100},
                    {'start': 0x2000, 'end': 0x2100}]
        with mock.patch.object(m, 'eh_frame_records',
                               return_value=(None, records)):
            self.assertEqual(m.fde_extent(b'x', 0x1000), (0x1000, 0x1100))
            self.assertIsNone(m.fde_extent(b'x', 0x3000))
            with self.assertRaises(ValueError):
                m.fde_extent(b'x', True)
        for bad in ([{'start': 0x1000, 'end': 0x900},
                     {'start': 0x1000, 'end': 0x1100}],
                    [{'start': True, 'end': 2}],
                    [{'start': 4096.0, 'end': 0x1100}],
                    [{'start': 0x1000}],
                    ['not-a-record']):
            with mock.patch.object(m, 'eh_frame_records',
                                   return_value=(None, bad)):
                with self.assertRaises(ValueError):
                    m.fde_extent(b'x', 0x1000)

    def test_authenticate_spellings(self):
        for bad in ('x', memoryview(b'x'), [120], None):
            with self.assertRaises(ValueError):
                m.authenticate(bad)
        with self.assertRaises(ValueError):
            m.authenticate(bytearray(b'not the target'))


class CaseIdentityTests(unittest.TestCase):
    def test_generate_cases_identity(self):
        cases = m.generate_cases()
        self.assertEqual(len(cases), m.CASE_COUNT)
        self.assertEqual(cases, m.generate_cases(m.CASE_COUNT, m.CASE_SEED))
        for count, seed in ((-5, m.CASE_SEED), (0, m.CASE_SEED),
                            (10, m.CASE_SEED), (True, m.CASE_SEED),
                            (2400.0, m.CASE_SEED), (2400, 'x'),
                            (2400, 1.5), (2400, -1), (2400, True)):
            with self.assertRaises(ValueError):
                m.generate_cases(count, seed)

    def test_run_cases_and_aggregate_identity(self):
        table = m.build_table()
        rows = m.run_cases([(1, b'a'), (2, bytearray(b'a'))], table)
        self.assertEqual(len(rows), 2)
        digest = m.case_aggregate(rows)
        self.assertEqual(len(digest), 64)
        for bad in ([(True, b'a')], [(2, [97])], [[2, b'a']],
                    [(4, memoryview(b'x' * 18))], 'cases'):
            with self.assertRaises(ValueError):
                m.run_cases(bad, table)
        for bad in ([(1, b'a', True)], [(256, b'a', 0)],
                    [(1, [97], 0)], [(1, b'a', -1)], [[1, b'a', 0]]):
            with self.assertRaises(ValueError):
                m.case_aggregate(bad)

    def test_main_cases_validated_before_binary(self):
        with self.assertRaises(ValueError):
            m.main(['--cases', '-5'])
        with self.assertRaises(SystemExit):
            m.main(['--check', '--out', 'somewhere'])


class RefusalReprTests(unittest.TestCase):
    def test_refusals_do_not_repr_unvalidated_values(self):
        # A refusal must stay a ValueError even when the rejected value's
        # __repr__ raises; formatting it into the message let a
        # RuntimeError escape instead.
        class Evil:
            def __repr__(self):
                raise RuntimeError('repr boom')

        table = m.build_table()
        for fn in (lambda: m.compute_checksum(Evil(), b'a'),
                   lambda: m.generate_cases(Evil()),
                   lambda: m.run_cases([Evil()], table),
                   lambda: m.case_aggregate([Evil()]),
                   lambda: m.file_offset({Evil(): section()}, 0x1000, 1),
                   lambda: m.file_offset({'.text': Evil()}, 0x1000, 1)):
            with self.assertRaises(ValueError):
                fn()
        # Valid controls unchanged.
        self.assertEqual(m.compute_checksum(0, b'a'), 0)
        self.assertEqual(
            m.compute_checksum(1, b'123456789'),
            m.compute_checksum_reference(1, b'123456789', table))


if __name__ == '__main__':
    unittest.main()
