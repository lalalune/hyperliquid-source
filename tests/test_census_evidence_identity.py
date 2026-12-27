"""Identity controls for the census evidence reader.

Shard paths, placement evidence paths and ``evidence_sha256`` keys all
identify one file by its canonical spelling. A respelling used to pass
containment, find the file, then miss the exact digest lookup, so an
authenticated placement silently dropped out of the census; an empty
prefix claimed every prior-candidate window. These fixtures pin the
one canonical identity for every path/prefix the reader touches, and
that valid registries keep their previous answers.
"""
import hashlib
import json
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from census_evidence import own_placements, owned_repeat_extents  # noqa: E402

DIGEST = 'a' * 64
RESPELLED = (
    './research/evidence.txt', 'research//evidence.txt',
    'research/./evidence.txt', 'research/evidence.txt/',
    'research\\evidence.txt', '../outside.txt', '/etc/passwd', '',
    'research /evidence.txt', 'research./evidence.txt',
    'research/evidence.txt:ads', 'research/evidence\x7f.txt',
)


def window(wid, start, end, **extra):
    return dict(id=wid, target='node115', start=start, end=end,
                target_body_sha256=DIGEST, **extra)


class CensusIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        path = self.root / 'research' / 'evidence.txt'
        path.parent.mkdir(parents=True)
        path.write_bytes(b'evidence bytes')
        self.good = hashlib.sha256(b'evidence bytes').hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def placement_row(self, evidence='research/evidence.txt', **extra):
        prior = dict(window('mine-10', 0x10, 0x20), evidence=evidence,
                     source={'body_sha256': 'b' * 64})
        row = window('mine-10', 0x10, 0x20, evidence=evidence,
                     source={'body_sha256': 'c' * 64}, prior_candidate=prior)
        row.update(extra)
        return row

    def registry(self, row=None, emap=None, shards=()):
        return dict(schema_version=1,
                    windows=[row if row is not None else self.placement_row()],
                    shards=list(shards),
                    evidence_sha256=(emap if emap is not None
                                     else {'research/evidence.txt': self.good}))

    def test_valid_placement_and_extents_unchanged(self):
        self.assertEqual(
            own_placements(self.root, self.registry(), 'mine-'),
            {(self.root / 'research' / 'evidence.txt', 'mine-10',
              0x10, 0x20, 'c' * 64)})
        registry = dict(schema_version=1, shards=[],
                        windows=[window('mine-10', 0x10, 0x20)])
        self.assertEqual(owned_repeat_extents(self.root, registry, 'mine-'),
                         {(0x10, 0x20): DIGEST})
        # A digest that does not match still simply does not recognize
        # the placement; only identity spellings became errors.
        registry = self.registry(emap={'research/evidence.txt': 'd' * 64})
        self.assertEqual(own_placements(self.root, registry, 'mine-'), set())

    def test_prefix_identity_is_one_for_both_helpers(self):
        for prefix in ('', None, 123, b'mine-', ['mine-']):
            with self.subTest(prefix=prefix):
                with self.assertRaises(ValueError):
                    own_placements(self.root, self.registry(), prefix)
                with self.assertRaises(ValueError):
                    owned_repeat_extents(
                        self.root, {'windows': []}, prefix)

    def test_respelled_evidence_paths_are_refused_not_dropped(self):
        for evidence in RESPELLED:
            with self.subTest(evidence=evidence):
                with self.assertRaises(ValueError):
                    own_placements(
                        self.root,
                        self.registry(self.placement_row(evidence)),
                        'mine-')
        # The archived-input path on the prior candidate is the same
        # identity.
        row = self.placement_row()
        row['prior_candidate']['path'] = './research/evidence.txt'
        with self.assertRaises(ValueError):
            own_placements(self.root, self.registry(row), 'mine-')

    def test_evidence_map_keys_are_canonical_and_unique(self):
        for key in RESPELLED:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    own_placements(self.root,
                                   self.registry(emap={key: self.good}),
                                   'mine-')
        composed = unicodedata.normalize('NFC', 'research/café.txt')
        decomposed = unicodedata.normalize('NFD', 'research/café.txt')
        for emap in ({'research/evidence.txt': self.good,
                      'Research/Evidence.txt': 'd' * 64},
                     {composed: self.good, decomposed: 'd' * 64}):
            with self.subTest(emap=list(emap)):
                with self.assertRaises(ValueError):
                    own_placements(self.root, self.registry(emap=emap),
                                   'mine-')

    def test_shard_spellings_are_canonical_and_listed_once(self):
        shard = self.root / 'research' / 'shard.json'
        shard.write_text(json.dumps({'schema_version': 1, 'windows': []}))
        for shards in (['./research/shard.json'], ['research//shard.json'],
                       ['research/shard.json/'],
                       ['research/shard.json', './research/shard.json'],
                       ['research/shard.json:ads']):
            with self.subTest(shards=shards):
                registry = dict(schema_version=1, windows=[], shards=shards)
                with self.assertRaises(ValueError):
                    owned_repeat_extents(self.root, registry, 'mine-')

    def test_non_json_numbers_in_a_shard_are_refused(self):
        shard = self.root / 'research' / 'shard.json'
        shard.write_text('{"schema_version": 1, "windows": [], "x": NaN}')
        registry = dict(schema_version=1, windows=[],
                        shards=['research/shard.json'])
        with self.assertRaises(ValueError):
            owned_repeat_extents(self.root, registry, 'mine-')

    def test_wave_measurement_digest_must_be_a_digest(self):
        wave = (self.root / 'research/work-items'
                / 'x-relocations-wave1/comparison.json')
        wave.parent.mkdir(parents=True)
        registry = dict(schema_version=1, windows=[window('mine-10', 0x10, 0x20)])
        row = dict(id='mine-10', start=0x10, end=0x20,
                   target_body_sha256=DIGEST)
        for digest in ('not-a-digest', ['x'], None):
            wave.write_text(json.dumps(
                {'records': [dict(row, source_body_sha256=digest)]}))
            with self.subTest(digest=digest):
                with self.assertRaises(ValueError):
                    own_placements(self.root, registry, 'mine-')
        # A real digest still recognizes the measurement.
        wave.write_text(json.dumps(
            {'records': [dict(row, source_body_sha256='b' * 64)]}))
        self.assertEqual(own_placements(self.root, registry, 'mine-'),
                         {(wave, 'mine-10', 0x10, 0x20, 'b' * 64)})

    def test_symlink_inside_root_still_authenticates(self):
        link = self.root / 'research' / 'alias.txt'
        try:
            link.symlink_to('evidence.txt')
        except OSError:
            self.skipTest('symlinks unavailable')
        registry = self.registry(
            self.placement_row('research/alias.txt'),
            emap={'research/alias.txt': self.good})
        self.assertEqual(
            own_placements(self.root, registry, 'mine-'),
            {(link, 'mine-10', 0x10, 0x20, 'c' * 64)})


if __name__ == '__main__':
    unittest.main()
