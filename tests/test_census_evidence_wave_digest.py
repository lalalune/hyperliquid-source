import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import census_evidence

TARGET_DIGEST = 'a' * 64
SOURCE_DIGEST = 'b' * 64


def wave_root(root, source_digest):
    wave = root / 'research/work-items/RE-000-relocations-wave1'
    wave.mkdir(parents=True)
    (wave / 'comparison.json').write_text(json.dumps({'records': [{
        'id': 'own-window-1',
        'start': 16,
        'end': 32,
        'target_body_sha256': TARGET_DIGEST,
        'source_body_sha256': source_digest,
    }]}))
    registry = {'windows': [{
        'id': 'own-window-1',
        'start': 16,
        'end': 32,
        'target_body_sha256': TARGET_DIGEST,
    }]}
    return registry


class WaveDigest(unittest.TestCase):
    def test_wave_row_with_a_real_digest_is_an_own_measurement(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            registry = wave_root(root, SOURCE_DIGEST)
            result = census_evidence.own_placements(root, registry, 'own-')
            self.assertEqual(len(result), 1)
            self.assertEqual(next(iter(result))[4], SOURCE_DIGEST)

    def test_wave_row_without_a_digest_is_refused(self):
        # A relocations-wave row naming a registered window was
        # accepted as an own measurement whatever its recorded
        # source digest spelled, so a bogus digest entered the
        # census result as if it authenticated a placement.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            registry = wave_root(root, 'not-a-digest')
            with self.assertRaises(ValueError):
                census_evidence.own_placements(root, registry, 'own-')


if __name__ == '__main__':
    unittest.main()
