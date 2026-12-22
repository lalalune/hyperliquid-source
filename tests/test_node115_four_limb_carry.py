"""Controls for the authenticated node #115 four-limb arithmetic bind."""
import json
import mmap
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import unittest

from tools import node115_four_limb_carry as b


class FourLimbCarry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.file = b.TARGET.open('rb')
        cls.data = mmap.mmap(cls.file.fileno(), 0, access=mmap.ACCESS_COPY)
        cls.sec = b.sections(cls.data)
        cls.record = b.extract(cls.data)

    @classmethod
    def tearDownClass(cls):
        cls.data.close()
        cls.file.close()

    def flip(self, pos, operation):
        old = self.data[pos]
        self.data[pos] = old ^ 1
        try:
            with self.assertRaises(ValueError):
                operation()
        finally:
            self.data[pos] = old

    def test_record_and_readme_counts(self):
        self.assertEqual(self.record, json.loads((b.PACKET / 'records.json').read_text()))
        readme = (b.PACKET / 'README.md').read_text()
        labels = {'Body bytes': 'body_bytes', 'Instructions': 'instructions',
                  'Padding bytes': 'padding_bytes', 'Callees': 'callees',
                  'Direct rel32 hits': 'direct_rel32_hits'}
        matches = re.findall(r'^- (Body bytes|Instructions|Padding bytes|Callees|Direct rel32 hits): (\d+)$',
                             readme, re.MULTILINE)
        self.assertEqual(len(matches), len(labels))
        self.assertEqual({labels[k]: int(v) for k, v in matches}, self.record['counts'])

    def test_boundary_vectors(self):
        m = 1 << 256
        vectors = [(0, 0, 0, 0), (m-1, 0, m-1, 0), (m-1, 1, 0, 1),
                   (m-1, m-1, m-2, 1), ((1 << 64)-1, 1, 1 << 64, 0),
                   ((1 << 192)-1, 1, 1 << 192, 0),
                   (1 << 255, 1 << 255, 0, 1)]
        for left, right, result, carry in vectors:
            self.assertEqual(b.model(left, right), (result, carry))
        # Operands are four qword limbs: -1 is all-ones, 2**256 is 0.
        self.assertEqual(b.model(-1, 1), (0, 1))
        self.assertEqual(b.model(m, 5), (5, 0))
        with self.assertRaises(ValueError):
            b.model(True, 0)
        class SubInt(int):
            pass
        for args in ((SubInt(5), 7), (5, SubInt(7))):
            with self.assertRaises(ValueError):
                b.model(*args)

    def test_wrong_digest_fails_before_output(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t)
            bad = path / 'wrong'
            bad.write_bytes(b'incorrect target')
            result = subprocess.run([sys.executable, str(b.ROOT / 'tools/node115_four_limb_carry.py'),
                                     '--binary', str(bad), '--out', str(path / 'out')],
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'digest mismatch', result.stderr)
            self.assertFalse((path / 'out').exists())

    def test_limb_carry_matches_integer_model(self):
        rng = random.Random(115)
        mask = (1 << 64) - 1
        for _ in range(1000):
            a, c = rng.getrandbits(256), rng.getrandbits(256)
            value = carry = 0
            for i in range(4):
                limb = ((a >> (64 * i)) & mask) + ((c >> (64 * i)) & mask) + carry
                value |= (limb & mask) << (64 * i)
                carry = limb >> 64
            self.assertEqual((value, carry), b.model(a, c))

    def test_mutated_body_decoder(self):
        offset = self.sec['.text']['offset'] + b.START - self.sec['.text']['address']
        self.flip(offset + 3, lambda: b.decode_body(b.read_va(self.data, self.sec['.text'], b.START, b.END - b.START)))

    def test_carry_opcode_mutation(self):
        offset = self.sec['.text']['offset'] + b.START - self.sec['.text']['address']
        self.flip(offset + 45, lambda: b.decode_body(b.read_va(self.data, self.sec['.text'], b.START, b.END - b.START)))

    def test_shifted_fde(self):
        frame = self.sec['.eh_frame']
        offset = frame['offset'] + b.FDE - frame['address']
        self.flip(offset + 8, lambda: b.decode_fde(self.data, frame))

    def test_wrong_call_target(self):
        text = self.sec['.text']
        va = 0x4fb85c7
        offset = text['offset'] + va - text['address']
        self.flip(offset + 1, lambda: b.decode_call(self.data, text, va))

    def test_changed_caller_census(self):
        text = self.sec['.text']
        va = 0x4fb93f7
        offset = text['offset'] + va - text['address']
        self.flip(offset + 1, lambda: b.scan_calls(self.data, text))

    def test_regeneration(self):
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / 'packet'
            subprocess.run([sys.executable, str(b.ROOT / 'tools/node115_four_limb_carry.py'),
                            '--out', str(out)], check=True, capture_output=True)
            for name in ('README.md', 'records.json', 'verify.py', 'MANIFEST.sha256'):
                self.assertEqual((out / name).read_bytes(), (b.PACKET / name).read_bytes())


class ReadVaExactTests(unittest.TestCase):
    # Synthetic section/data: no pinned binary needed.
    def setUp(self):
        self.data = b'0123456789'
        self.sec = {'address': 0x1000, 'offset': 0, 'size': 10,
                    'flags': 6}

    def test_exact_read_unchanged(self):
        self.assertEqual(b.read_va(self.data, self.sec, 0x1000, 4),
                         b'0123')
        self.assertEqual(b.read_va(self.data, self.sec, 0x100A, 0),
                         b'')

    def test_negative_bool_and_subclass_size_refused(self):
        # size=-1 used to slice data[0:-1] and return 9 bytes;
        # True read one byte; a subclass spelled another extent.
        class SubInt(int):
            pass
        for size in (-1, True, SubInt(4), 4.0, None):
            with self.assertRaises(ValueError):
                b.read_va(self.data, self.sec, 0x1000, size)

    def test_lying_address_and_section_refused(self):
        class Lying(int):
            def __ge__(self, other):
                return True

            def __add__(self, other):
                return 0x1000

            def __sub__(self, other):
                return 0
        with self.assertRaises(ValueError):
            b.read_va(self.data, self.sec, Lying(0x9999), 4)
        for sec in (dict(self.sec, size=True),
                    dict(self.sec, offset=-1),
                    {k: v for k, v in self.sec.items()
                     if k != 'offset'}):
            with self.assertRaises(ValueError):
                b.read_va(self.data, sec, 0x1000, 4)

    def test_short_data_refused_not_truncated(self):
        with self.assertRaises(ValueError):
            b.read_va(b'012', self.sec, 0x1000, 4)


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        from tools import node115_four_limb_carry as mod
        for condition in (1, 0, 'false', '', None, [1]):
            with self.assertRaisesRegex(ValueError, 'exact bool'):
                mod.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.assertRaisesRegex(ValueError, 'exact str'):
                mod.require(True, message)
        mod.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            mod.require(False, 'checked fact')


if __name__ == '__main__':
    unittest.main()
