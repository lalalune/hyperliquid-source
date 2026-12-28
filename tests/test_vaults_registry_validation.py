"""Validated-reader tests for the vaults registry read/replace helpers."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import vaults_registry_i3925 as vr
from vaults_registry_i3925 import (overlaps, read_index, read_shard,
                                   replace_windows, upsert_windows)

ROOT = Path(__file__).resolve().parents[1]
SHA = 'a' * 64
SHA2 = 'b' * 64


def dump(obj):
    return json.dumps(obj, separators=(',', ':')) + '\n'


class RegistryFixture:
    """A minimal index + one shard inside the repo tree (shard paths are
    repository-relative, as in the live registry)."""

    def __init__(self, test):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / 'research')
        test.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.shard_rel = f"research/{self.dir.name}/shard.json"
        self.index_path = self.dir / 'index.json'
        self.shard_path = self.dir / 'shard.json'
        self.index = {'schema_version': 1, 'shards': [self.shard_rel],
                      'windows': [{'id': 'inline-1', 'target': 'node115',
                                   'start': 0, 'end': 16}],
                      'evidence_sha256': {'research/old.json': SHA}}
        self.shard = {'schema_version': 1,
                      'windows': [{'id': 'shard-1', 'target': 'node115',
                                   'start': 8, 'end': 24},
                                  {'id': 'inline-1', 'stale': True}]}
        self.write()

    def write(self, index=None, shard=None):
        self.index_path.write_text(
            index if isinstance(index, str) else dump(self.index if index is None else index),
            encoding='utf-8')
        self.shard_path.write_text(
            shard if isinstance(shard, str) else dump(self.shard if shard is None else shard),
            encoding='utf-8')

    def bytes(self):
        return self.index_path.read_bytes(), self.shard_path.read_bytes()


class LiveRegistryTests(unittest.TestCase):
    def test_live_index_and_vaults_shard_unchanged(self):
        raw = (ROOT / vr.INDEX).read_bytes()
        self.assertEqual(read_index(ROOT / vr.INDEX), json.loads(raw))
        self.assertEqual((ROOT / vr.INDEX).read_bytes(), raw)
        shard = 'research/byte-windows/fp-vaults.json'
        raw = (ROOT / shard).read_bytes()
        self.assertEqual(read_shard(shard), json.loads(raw))
        self.assertEqual((ROOT / shard).read_bytes(), raw)


class ValidWriteTests(unittest.TestCase):
    def test_replace_every_copy_and_pin_evidence(self):
        fx = RegistryFixture(self)
        replace_windows([{'id': 'inline-1', 'target': 'node115', 'start': 0, 'end': 32},
                         {'id': 'shard-1', 'target': 'node115', 'start': 8, 'end': 24}],
                        evidence={'research/new.json': SHA2}, index=fx.index_path)
        idx = json.loads(fx.index_path.read_text(encoding='utf-8'))
        shard = json.loads(fx.shard_path.read_text(encoding='utf-8'))
        self.assertEqual(idx['windows'][0]['end'], 32)
        self.assertEqual(shard['windows'][1]['end'], 32)  # stale copy replaced too
        self.assertNotIn('stale', shard['windows'][1])
        self.assertEqual(idx['evidence_sha256'],
                         {'research/old.json': SHA, 'research/new.json': SHA2})
        # On-disk form is the historical compact dump, byte for byte.
        self.assertEqual(fx.index_path.read_text(encoding='utf-8'), dump(idx))
        self.assertEqual(fx.shard_path.read_text(encoding='utf-8'), dump(shard))

    def test_upsert_old_and_fresh_then_idempotent(self):
        fx = RegistryFixture(self)
        fresh = {'id': 'fresh-1', 'target': 'node115', 'start': 64, 'end': 80}
        counts = upsert_windows(
            [{'id': 'shard-1', 'target': 'node115', 'start': 8, 'end': 40}, fresh],
            shard=fx.shard_rel, evidence={'research/new.json': SHA2},
            index=fx.index_path)
        self.assertEqual(counts, (1, 1))
        shard = json.loads(fx.shard_path.read_text(encoding='utf-8'))
        self.assertEqual([w['id'] for w in shard['windows']],
                         ['shard-1', 'inline-1', 'fresh-1'])
        self.assertEqual(shard['windows'][0]['end'], 40)
        idx = json.loads(fx.index_path.read_text(encoding='utf-8'))
        self.assertEqual(idx['evidence_sha256']['research/new.json'], SHA2)
        counts = upsert_windows([fresh], shard=fx.shard_rel, index=fx.index_path)
        self.assertEqual(counts, (1, 0))

    def test_overlaps_valid_and_malformed_range(self):
        fx = RegistryFixture(self)
        pairs = overlaps(fx.index_path)
        self.assertEqual([(a[2], b[2]) for a, b in pairs],
                         [('inline-1', 'shard-1')])
        fx.index['windows'][0]['end'] = 0
        fx.write()
        with self.assertRaises(ValueError):
            overlaps(fx.index_path)


class MalformedIndexTests(unittest.TestCase):
    def test_malformed_index_refused_before_any_write(self):
        fx = RegistryFixture(self)
        good = json.loads(dump(fx.index))
        docs = [
            '{"schema_version":1,"windows":[],"windows":[]}',  # duplicate: last won
            dump({**good, 'x': float('nan')}).replace('NaN', 'NaN'),
            '{"schema_version":1,"x":Infinity}',
            '{"schema_version":1,"x":1e999}',
            'not json', '', '[]', '"index"',
            dump({k: v for k, v in good.items() if k != 'schema_version'}),
            dump({**good, 'schema_version': True}),
            dump({**good, 'schema_version': 2}),
            dump({**good, 'schema_version': '1'}),
            dump({**good, 'shards': fx.shard_rel}),       # string iterated per char
            dump({**good, 'shards': [fx.shard_rel, fx.shard_rel]}),
            dump({**good, 'shards': ['../outside.json']}),
            dump({**good, 'shards': ['/etc/passwd']}),
            dump({**good, 'shards': [42]}),
            dump({**good, 'windows': {'id': 'x'}}),
            dump({**good, 'windows': [42]}),
            dump({**good, 'windows': [{'id': 42}]}),
            dump({**good, 'windows': [{'id': ''}]}),
            dump({**good, 'windows': [{}]}),
            dump({**good, 'data_windows': {}}),
            dump({**good, 'evidence_sha256': []}),
            dump({**good, 'evidence_sha256': {'research/x.json': 'not-a-digest'}}),
            dump({**good, 'evidence_sha256': {'research/x.json': 42}}),
            dump({**good, 'targets': []}),
        ]
        for doc in docs:
            fx.write(index=doc)
            before = fx.bytes()
            with self.assertRaises(ValueError, msg=doc):
                replace_windows([{'id': 'shard-1'}], index=fx.index_path)
            self.assertEqual(fx.bytes(), before, doc)

    def test_invalid_utf8_index_refused(self):
        fx = RegistryFixture(self)
        fx.index_path.write_bytes(b'{"schema_version":1,"x":"\xff"}')
        before = fx.bytes()
        with self.assertRaises(ValueError):
            replace_windows([{'id': 'shard-1'}], index=fx.index_path)
        self.assertEqual(fx.bytes(), before)


class MalformedShardTests(unittest.TestCase):
    def test_malformed_shard_refused_before_any_write(self):
        fx = RegistryFixture(self)
        good = json.loads(dump(fx.shard))
        docs = [
            '{"schema_version":1,"windows":[],"windows":[]}',
            '{"schema_version":1,"windows":[],"x":NaN}',
            '{"schema_version":1,"x":-Infinity}',
            '[]', 'not json',
            dump({k: v for k, v in good.items() if k != 'schema_version'}),
            dump({**good, 'schema_version': True}),
            dump({'schema_version': 1}),                  # windows missing
            dump({**good, 'windows': {'id': 'shard-1'}}),  # extend iterated keys
            dump({**good, 'windows': [{'id': None}]}),
            dump({**good, 'data_windows': [42]}),
            # Nested shard list: load() refuses it, so the write path
            # must not rewrite around the windows it names.
            dump({**good, 'shards': ['research/byte-windows/nested.json']}),
        ]
        for doc in docs:
            fx.write(shard=doc)
            before = fx.bytes()
            with self.assertRaises(ValueError, msg=doc):
                replace_windows([{'id': 'inline-1'}],
                                evidence={'research/new.json': SHA2},
                                index=fx.index_path)
            self.assertEqual(fx.bytes(), before, doc)


class MistypedInputTests(unittest.TestCase):
    def test_mistyped_windows_and_evidence_refused_before_any_write(self):
        fx = RegistryFixture(self)
        bad_windows = [
            'shard-1', {'id': 'shard-1'}, [42], [{}], [{'id': 42}],
            [{'id': True}], [{'id': ''}], [{'id': ' shard-1 '}],
            [{'id': 'shard-1'}, {'id': 'shard-1'}],       # duplicate input id
            [{'id': 'shard-1', 'x': float('nan')}],
            [{'id': 'shard-1', 'x': float('inf')}],
            [{'id': 'shard-1', 'x': (1, 2)}],             # tuple spelled as array
            [{'id': 'shard-1', 1: 'x'}],                  # int key spelled as string
            [{'id': 'shard-1', 'x': {1, 2}}],
        ]
        for windows in bad_windows:
            before = fx.bytes()
            with self.assertRaises(ValueError, msg=repr(windows)):
                replace_windows(windows, index=fx.index_path)
            self.assertEqual(fx.bytes(), before)
        for evidence in [[], 'x', {'research/x.json': 'nope'},
                         {'research/x.json': SHA.upper()}, {42: SHA}, {'': SHA}]:
            before = fx.bytes()
            with self.assertRaises(ValueError, msg=repr(evidence)):
                replace_windows([{'id': 'shard-1'}], evidence=evidence,
                                index=fx.index_path)
            self.assertEqual(fx.bytes(), before)

    def test_unknown_id_still_key_error_and_nothing_written(self):
        fx = RegistryFixture(self)
        before = fx.bytes()
        with self.assertRaises(KeyError):
            replace_windows([{'id': 'nope-1'}], index=fx.index_path)
        self.assertEqual(fx.bytes(), before)


class UpsertGuardTests(unittest.TestCase):
    def test_unlisted_or_escaping_shard_refused(self):
        fx = RegistryFixture(self)
        for shard in ('research/byte-windows/other.json', '../outside.json',
                      '/tmp/outside.json', ''):
            before = fx.bytes()
            with self.assertRaises(ValueError, msg=shard):
                upsert_windows([{'id': 'fresh-1'}], shard=shard, index=fx.index_path)
            self.assertEqual(fx.bytes(), before)

    def test_malformed_fresh_shard_refused_before_replacing_old(self):
        # Regression: the fresh shard used to be parsed bare and only
        # extended after old windows were replaced, so a mistyped
        # windows field crashed mid-upsert with the old set rewritten.
        fx = RegistryFixture(self)
        fx.write(shard=dump({'schema_version': 1, 'windows': {'id': 'shard-1'}}))
        before = fx.bytes()
        with self.assertRaises(ValueError):
            upsert_windows([{'id': 'inline-1', 'end': 99}, {'id': 'fresh-1'}],
                           shard=fx.shard_rel, index=fx.index_path)
        self.assertEqual(fx.bytes(), before)

    def test_malformed_evidence_refused_before_append(self):
        fx = RegistryFixture(self)
        before = fx.bytes()
        with self.assertRaises(ValueError):
            upsert_windows([{'id': 'fresh-1'}], shard=fx.shard_rel,
                           evidence={'research/x.json': 'nope'}, index=fx.index_path)
        self.assertEqual(fx.bytes(), before)


if __name__ == '__main__':
    unittest.main()
