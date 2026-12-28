"""packet_files.measure must measure the source extent the row records."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import packet_files  # noqa: E402


def digest(data):
    return hashlib.sha256(data).hexdigest()


class MeasureSourceExtentTests(unittest.TestCase):
    def setUp(self):
        self.body = b'abcd'
        packet_files._cache['work/t/source.bin'] = self.body
        self.addCleanup(packet_files._cache.pop, 'work/t/source.bin', None)
        self._target = packet_files._target
        packet_files._target = lambda row: self.body
        self.addCleanup(setattr, packet_files, '_target', self._target)

    def row(self, **source):
        source.setdefault('path', 'work/t/source.bin')
        source.setdefault('body_sha256', digest(self.body))
        return {'id': 'node115-x', 'start': 0, 'end': 4,
                'target_body_sha256': digest(self.body), 'source': source}

    def test_recorded_extent_measures(self):
        result = packet_files.measure(
            self.row(encoding='binary', offset=0, length=4))
        self.assertTrue(result['raw_equal'])

    def test_wrapping_or_truncating_extents_are_refused(self):
        # offset=-4/length=8 slices data[-4:4] == the whole body, and
        # offset=0/length=99 truncates to it: both digests match, so
        # only the extent check keeps the recorded excerpt honest.
        for source in ({'offset': -4, 'length': 8},
                       {'offset': 0, 'length': 99},
                       {'offset': 4, 'length': 1},
                       {'offset': True, 'length': 4},
                       {'offset': 0, 'length': 4.0},
                       {'offset': 0, 'length': 0}):
            with self.subTest(source=source):
                with self.assertRaisesRegex(ValueError, 'outside the source'):
                    packet_files.measure(self.row(**source))

    def test_unknown_encoding_is_refused_not_read_as_binary(self):
        with self.assertRaisesRegex(ValueError, 'unknown source encoding'):
            packet_files.measure(
                self.row(encoding='base64', offset=0, length=4))


if __name__ == '__main__':
    unittest.main()
