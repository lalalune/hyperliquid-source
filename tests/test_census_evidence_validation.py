"""Validated-reader controls for tools/census_evidence.py.

Both census helpers re-read the byte-windows shards themselves; these
fixtures pin that the whole registry (index rows plus every shard) is
read through one validated reader before either helper scans it, and
that valid registries keep their previous answers.
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import census_evidence as ce  # noqa: E402
from census_evidence import own_placements, owned_repeat_extents  # noqa: E402

DIGEST = 'a' * 64


def window(wid, start, end, **extra):
    return dict(id=wid, target='node115', start=start, end=end,
                target_body_sha256=DIGEST, **extra)


class CensusReaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def shard(self, name, payload):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload if isinstance(payload, str) else json.dumps(payload))
        return name

    def registry(self, windows=(), shards=(), **extra):
        return dict(schema_version=1, windows=list(windows),
                    shards=list(shards), **extra)

    def extents(self, registry):
        return owned_repeat_extents(self.root, registry, 'mine-')

    def test_valid_shard_windows_are_scanned(self):
        # An overlapping window that lives only in a shard still blocks
        # the sole-owned answer; a disjoint own shard window is kept.
        overlap = self.shard('research/shard-a.json', {
            'schema_version': 1, 'windows': [window('other-18', 0x18, 0x30)]})
        own = self.shard('research/shard-b.json', {
            'schema_version': 1, 'windows': [window('mine-40', 0x40, 0x50)]})
        registry = self.registry([window('mine-10', 0x10, 0x20)], [overlap, own])
        self.assertEqual(self.extents(registry), {(0x40, 0x50): DIGEST})
        # A finite float in an extra shard field stays readable.
        finite = self.shard(
            'research/shard-c.json',
            '{"schema_version": 1, "windows": [%s], "pad": 1.5}'
            % json.dumps(window('mine-60', 0x60, 0x70)))
        self.assertEqual(self.extents(self.registry(shards=[finite])),
                         {(0x60, 0x70): DIGEST})

    def test_malformed_shards_are_refused(self):
        cases = {
            'duplicate windows key': (
                '{"schema_version": 1, "windows": [], "windows": [%s]}'
                % json.dumps(window('mine-10', 0x10, 0x20))),
            'malformed json': '{"schema_version": 1, "windows": [',
            'not an object': '[]',
            'windows not a list': {'schema_version': 1, 'windows': {}},
            'missing windows': {'schema_version': 1},
            'unknown schema': {'schema_version': 2, 'windows': []},
            'missing schema': {'windows': []},
            'nested shards': {'schema_version': 1, 'windows': [],
                              'shards': ['research/inner.json']},
            # Non-JSON constants and overflowing literals are refused
            # wherever they sit, as the registry reader refuses them;
            # a finite float in an extra field stays readable (below).
            'non-json constant': (
                '{"schema_version": 1, "windows": [], "pad": NaN}'),
            'overflow float': (
                '{"schema_version": 1, "windows": [], "pad": 1e999}'),
            'negative overflow float': (
                '{"schema_version": 1, "windows": [%s], "pad": -1e999}'
                % json.dumps(window('mine-10', 0x10, 0x20))),
        }
        for name, payload in cases.items():
            with self.subTest(name=name):
                shard = self.shard('research/shard.json', payload)
                with self.assertRaises(ValueError):
                    self.extents(self.registry(shards=[shard]))

    def test_shard_paths_are_contained_and_listed_once(self):
        good = self.shard('research/shard.json', {'schema_version': 1, 'windows': []})
        for shards in (['../outside.json'], ['/etc/passwd'], ['research\\shard.json'],
                       ['research/missing.json'], [good, good],
                       [good, 'research/SHARD.json'], [42]):
            with self.subTest(shards=shards):
                with self.assertRaises(ValueError):
                    self.extents(self.registry(shards=shards))

    def test_malformed_rows_are_refused_wherever_they_live(self):
        bad_rows = [
            'not-a-row',
            window('', 0x10, 0x20),
            dict(window('mine-10', 0x10, 0x20), id=7),
            window('mine-10', 0x20, 0x20),
            window('mine-10', -1, 0x20),
            dict(window('mine-10', 0x10, 0x20), start=True),
            dict(window('mine-10', 0x10, 0x20), end='32'),
            dict(window('mine-10', 0x10, 0x20), target=''),
            dict(window('mine-10', 0x10, 0x20), target_body_sha256='short'),
            {k: v for k, v in window('mine-10', 0x10, 0x20).items()
             if k != 'target_body_sha256'},
        ]
        for row in bad_rows:
            with self.subTest(row=row):
                with self.assertRaises(ValueError):
                    self.extents(self.registry([row]))
                shard = self.shard('research/shard.json',
                                   {'schema_version': 1, 'windows': [row]})
                with self.assertRaises(ValueError):
                    self.extents(self.registry(shards=[shard]))
        # A repeated id across index and shard hides one window behind
        # the other; refuse instead of scanning either.
        shard = self.shard('research/shard.json', {
            'schema_version': 1, 'windows': [window('mine-10', 0x40, 0x50)]})
        with self.assertRaises(ValueError):
            self.extents(self.registry([window('mine-10', 0x10, 0x20)], [shard]))
        with self.assertRaises(ValueError):
            self.extents({'windows': 'not-a-list'})
        with self.assertRaises(ValueError):
            self.extents(self.registry(shards='not-a-list'))

    def placement_registry(self, row, evidence=b'evidence bytes'):
        path = self.root / 'research' / 'evidence.txt'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(evidence)
        return self.registry(
            [row], evidence_sha256={'research/evidence.txt':
                                    hashlib.sha256(evidence).hexdigest()})

    def placement_row(self, **extra):
        prior = dict(window('mine-10', 0x10, 0x20), evidence='research/evidence.txt',
                     source={'body_sha256': 'b' * 64})
        row = window('mine-10', 0x10, 0x20, evidence='research/evidence.txt',
                     source={'body_sha256': 'c' * 64}, prior_candidate=prior)
        row.update(extra)
        return row

    def test_valid_placement_is_recognized(self):
        registry = self.placement_registry(self.placement_row())
        self.assertEqual(
            own_placements(self.root, registry, 'mine-'),
            {(self.root / 'research' / 'evidence.txt', 'mine-10', 0x10, 0x20,
              'c' * 64)})

    def test_malformed_placements_are_refused(self):
        rows = [
            self.placement_row(prior_candidate='not-an-object'),
            self.placement_row(evidence='../outside.txt'),
            self.placement_row(evidence='/etc/passwd'),
            self.placement_row(source={'body_sha256': 'short'}),
            self.placement_row(source=None),
            self.placement_row(evidence='research/missing.txt'),
        ]
        cyclic = self.placement_row()
        cyclic['prior_candidate']['prior_candidate'] = cyclic['prior_candidate']
        rows.append(cyclic)
        for row in rows:
            with self.subTest(row=str(row)[:80]):
                with self.assertRaises(ValueError):
                    own_placements(self.root, self.placement_registry(row), 'mine-')
        registry = self.placement_registry(self.placement_row())
        registry['evidence_sha256'] = {'research/evidence.txt': 'short'}
        with self.assertRaises(ValueError):
            own_placements(self.root, registry, 'mine-')
        del registry['evidence_sha256']
        with self.assertRaises(ValueError):
            own_placements(self.root, registry, 'mine-')



class ExactCensusSpellingsTest(unittest.TestCase):
    def test_path_and_prefix_require_exact_str(self):
        class Text(str): pass
        with self.assertRaises(ValueError):
            ce._canonical_path(Text('research/x.json'), 'shard')
        with self.assertRaises(ValueError):
            ce._check_prefix(Text('mine-'))
        self.assertEqual(ce._canonical_path('research/x.json', 'shard'),
                         'research/x.json')
        self.assertEqual(ce._check_prefix('mine-'), 'mine-')

if __name__ == '__main__':
    unittest.main()
