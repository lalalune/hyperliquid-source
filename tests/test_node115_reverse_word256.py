"""Static controls for the #115 reverse-and-append instruction certificate."""
import importlib.util
import json
import mmap
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import node115_reverse_word256 as bind
from elf_index import sections

spec = importlib.util.spec_from_file_location('packet_verifier', bind.PACKET / 'verify.py')
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class BindTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.file = bind.TARGET.open('rb')
        cls.data = mmap.mmap(cls.file.fileno(), 0, access=mmap.ACCESS_READ)
        cls.record = bind.evidence(cls.data)
        cls.text = next(s for s in sections(cls.data) if s['name'] == '.text')
        off = cls.record['window']['file_offset']
        cls.body = cls.data[off:off + bind.END - bind.START]

    @classmethod
    def tearDownClass(cls):
        cls.data.close()
        cls.file.close()

    def test_regeneration_and_readme_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            shutil.copy(bind.PACKET / 'verify.py', out / 'verify.py')
            record = bind.generate(self.data, out)
            for name in ('README.md', 'records.json', 'MANIFEST.sha256', 'verify.py'):
                self.assertEqual((out / name).read_bytes(), (bind.PACKET / name).read_bytes(), name)
            self.assertTrue(verifier.verify(out))
            readme = (out / 'README.md').read_text()
            self.assertIn('**%d callees**' % len(record['callees']), readme)
            self.assertIn('**%d direct-call/jump candidates**' % len(record['direct_rel32_candidates']), readme)
            self.assertIn('**%d relative relocations**' % len(record['relative_relocations']), readme)
            self.assertIn('%d decoded instructions' % len(record['instructions']), readme)
            self.assertIn('(%d bytes)' % record['window']['size'], readme)
            self.assertIn('preceding %d and following %d bytes' % (
                len(bytes.fromhex(record['window']['padding_before'])),
                len(bytes.fromhex(record['window']['padding_after']))), readme)
            self.assertEqual(json.loads((out / 'records.json').read_text()), record)

    def test_success_vectors(self):
        source = bytes(range(32))
        for count in (0, 1, 1022, 1023):
            result = bind.model(count, source)
            self.assertEqual(result, {'count': count + 1, 'cursor_delta': 32,
                                      'slot': bytes.fromhex('1f1e1d1c1b1a19181716151413121110'
                                                            '0f0e0d0c0b0a09080706050403020100'), 'rax': 0})
        source = bytes.fromhex('1122334455667788' * 4)
        self.assertEqual(bind.model(4, source)['slot'], bytes.fromhex('8877665544332211' * 4))

    def test_failure_vectors_and_register_width(self):
        for count, expected in ((1024, 0x42d), (1025, 0x42d), (2**64 - 1, 0xffffffffffffff2d)):
            self.assertEqual(bind.model(count, bytes(32)),
                             {'count': count, 'cursor_delta': 0, 'slot': None, 'rax': expected})
        # Native qword read of the count at state +0x30.
        self.assertEqual(bind.model(2**64 + 1023, bytes(32))['count'], 1024)
        self.assertEqual(bind.model(-1, bytes(32)),
                         {'count': 2**64 - 1, 'cursor_delta': 0, 'slot': None,
                          'rax': 0xffffffffffffff2d})

    def test_invalid_model_inputs(self):
        for count, data in ((True, bytes(32)), (1.0, bytes(32)), (0, bytes(31))):
            with self.assertRaises(ValueError):
                bind.model(count, data)

    def test_wrong_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            shutil.copy(bind.PACKET / 'verify.py', out / 'verify.py')
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                bind.generate(b'not node 115', out)
            self.assertEqual(sorted(p.name for p in out.iterdir()), ['verify.py'])

    def test_mutated_instruction_and_branch(self):
        for index in (0, 11, 13, len(self.body) - 2):
            damaged = bytearray(self.body)
            damaged[index] ^= 1
            with self.assertRaises(ValueError):
                bind.decode(damaged)
        with self.assertRaises(ValueError):
            bind.decode(self.body[:-1])

    def test_shifted_fde(self):
        row = dict(self.record['window']['fde'])
        for key in ('start', 'end', 'fde', 'cie'):
            altered = dict(row)
            altered[key] += 1
            with self.assertRaisesRegex(ValueError, 'FDE mismatch'):
                bind.validate_fde(altered)

    def test_scan_detects_calls_and_jumps_at_every_byte(self):
        # Include a hit inside a non-instruction prefix: the census is bytewise.
        start = bind.START - 32
        raw = bytearray(b'\x90' * 48)
        for offset, opcode in ((1, 0xe8), (20, 0xe9)):
            raw[offset] = opcode
            struct.pack_into('<i', raw, offset + 1, bind.START - (start + offset + 5))
        result = bind.direct_scan(raw, {'address': start, 'offset': 0, 'size': len(raw)})
        self.assertEqual(result, [{'va': start + 1, 'opcode': 'e8'},
                                  {'va': start + 20, 'opcode': 'e9'}])
        raw[22] ^= 1
        self.assertEqual(bind.direct_scan(raw, {'address': start, 'offset': 0, 'size': len(raw)}),
                         [{'va': start + 1, 'opcode': 'e8'}])

    def test_wrong_direct_target_fails_closed(self):
        with self.assertRaisesRegex(ValueError, 'unexpected scan target'):
            bind.direct_scan(self.data, self.text, bind.START + 1)

    def test_relocation_target_corruption(self):
        secs = sections(self.data)
        rela = next(s for s in secs if s['name'] == '.rela.dyn')
        damaged = bytearray(self.data[rela['offset']:rela['offset'] + rela['size']])
        row = self.record['relative_relocations'][0]
        struct.pack_into('<q', damaged, row['file_offset'] - rela['offset'] + 16, bind.START + 1)
        new_rela = dict(rela, offset=0)
        with self.assertRaisesRegex(ValueError, 'relocation targets mismatch'):
            bind.relocations(damaged, [new_rela, next(s for s in secs if s['name'] == '.data.rel.ro')])

    def test_manifest_corruption_and_whitelist(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            for name in ('README.md', 'records.json', 'MANIFEST.sha256', 'verify.py'):
                shutil.copy(bind.PACKET / name, out / name)
            (out / 'records.json').write_text('{}')
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                verifier.verify(out)
            manifest = (out / 'MANIFEST.sha256').read_text().replace('README.md', '../README.md')
            (out / 'MANIFEST.sha256').write_text(manifest)
            with self.assertRaisesRegex(ValueError, 'whitelist'):
                verifier.verify(out)


class ReverseWord256DirectScanExtentTests(unittest.TestCase):
    def test_inexact_or_out_of_range_extents_refuse(self):
        class EvilInt(int):
            pass

        class EvilDict(dict):
            pass

        data = b'\x90' * 48
        good = {'address': bind.START - 32, 'offset': 0, 'size': len(data)}
        cases = [
            (data, dict(good, size=10**6)),
            (data, dict(good, offset=-10)),
            (data, dict(good, size=-1)),
            (data, dict(good, offset=100, size=10)),
            (data, dict(good, size=True)),
            (data, dict(good, address=float(bind.START - 32))),
            (data, dict(good, address=EvilInt(bind.START - 32))),
            (data, EvilDict(good)),
            (data, dict(good, address=2**64 - 10)),
            (data, {'address': bind.START - 32, 'offset': 0}),
            (list(data), good),
            (memoryview(data), good),
            (None, good),
        ]
        for args in cases:
            with self.assertRaises(ValueError):
                bind.direct_scan(*args)
        with self.assertRaisesRegex(ValueError, 'unexpected scan target'):
            bind.direct_scan(data, good, EvilInt(bind.START))

    def test_genuine_extents_unchanged(self):
        raw = bytearray(b'\x90' * 48)
        start = bind.START - 32
        for offset, opcode in ((1, 0xe8), (20, 0xe9)):
            raw[offset] = opcode
            struct.pack_into('<i', raw, offset + 1, bind.START - (start + offset + 5))
        text = {'address': start, 'offset': 0, 'size': len(raw)}
        expected = [{'va': start + 1, 'opcode': 'e8'},
                    {'va': start + 20, 'opcode': 'e9'}]
        self.assertEqual(bind.direct_scan(raw, text), expected)
        self.assertEqual(bind.direct_scan(bytes(raw), text), expected)
        self.assertEqual(bind.direct_scan(b'', {'address': 0, 'offset': 0, 'size': 0}), [])



def _pinned_constants_refused_1345():
    # OPS rebound substituted the instruction forms, START/END rebound
    # moved the leaf extent, FDE/CIE rebound moved the unwind records,
    # SHA/BODY_SHA rebound moved the identities; any name deleted passed
    # unchecked.
    import node115_reverse_word256 as mod
    names = ('SHA', 'START', 'END', 'BODY_SHA', 'FDE', 'CIE', 'OPS')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.model(0, bytes(range(32)))
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.OPS = []
        try:
            refused()
        finally:
            mod.OPS = saved['OPS']
        del mod.SHA
        try:
            refused()
        finally:
            mod.SHA = saved['SHA']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.model(0, bytes(range(32))) == {
        'count': 1, 'cursor_delta': 32,
        'slot': bytes(range(31, -1, -1)), 'rax': 0}
    assert mod.model(1024, bytes(32)) == {
        'count': 1024, 'cursor_delta': 0, 'slot': None,
        'rax': 0x42D}
    assert len(mod.OPS) > 0


class PinnedConstantsRefused1345(unittest.TestCase):
    def test_pinned_constants_refused_1345(self):
        _pinned_constants_refused_1345()

if __name__ == '__main__':
    unittest.main()


class ReverseWord256ModelSourceTests(unittest.TestCase):
    def test_inexact_source_shapes_refuse(self):
        for source in (list(range(32)), tuple(range(32)), 'x' * 32,
                       ['x'] * 32, [1.5] * 32, bytearray(32), 12345, None):
            with self.assertRaisesRegex(ValueError, '32 input bytes'):
                bind.model(0, source)

    def test_genuine_bytes_unchanged(self):
        source = bytes(range(32))
        self.assertEqual(bind.model(0, source),
                         {'count': 1, 'cursor_delta': 32,
                          'slot': source[::-1], 'rax': 0})
        self.assertEqual(bind.model(1024, source),
                         {'count': 1024, 'cursor_delta': 0, 'slot': None,
                          'rax': 0x42d})
