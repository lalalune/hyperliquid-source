"""Registration reads the whole registry through the validated contract.

register_census_delta rewrites the byte-windows index and any shard holding
prefix rows, so a malformed registry must be refused before anything is
written: repeated JSON keys would drop shadowed rows in the rewrite, an
escaping shard path would be rewritten outside the repository, and a delta
window inside a wide registered span must not slip past the overlap check.
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import register_census_delta


def window(wid, start, end, target='node115'):
    return {'id': wid, 'target': target, 'start': start, 'end': end}


class RegisterCensusDeltaValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'research/byte-windows').mkdir(parents=True)
        self.packet = self.root / 'packet'
        self.packet.mkdir()
        (self.packet / 'census.json').write_text('{"records": []}')
        (self.packet / 'bodies.bin').write_bytes(b'x')
        self.old_root = register_census_delta.ROOT
        register_census_delta.ROOT = self.root
        self.addCleanup(setattr, register_census_delta, 'ROOT', self.old_root)
        self.write_packet([window('pkt-a', 100, 200)])

    def write_packet(self, windows, prefix='pkt-', evidence=None):
        (self.packet / 'census.py').write_text(
            'WINDOW_PREFIX = %r\n'
            'def build_delta(records, bodies_sha, census_sha):\n'
            '    return {"windows": %r, "evidence_sha256": %r}\n'
            % (prefix, windows, evidence or {}))

    def write_registry(self, windows, shards=(), evidence=None):
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': windows, 'shards': list(shards),
             'evidence_sha256': evidence or {}}))

    def registry_bytes(self):
        return (self.root / 'research/byte-windows.json').read_bytes()

    def test_valid_registration_replaces_prefix_and_merges_evidence(self):
        shard = 'research/byte-windows/s1.json'
        (self.root / shard).write_text(json.dumps({'windows': [
            window('pkt-old', 100, 200), window('other', 1000, 1100)]}))
        digest = hashlib.sha256(b'x').hexdigest()
        self.write_registry([window('pkt-inline', 300, 400)], [shard])
        self.write_packet([window('pkt-a', 100, 200)],
                          evidence={'packet/bodies.bin': digest})
        register_census_delta.register(self.packet)
        registry = json.loads(self.registry_bytes())
        sharded = json.loads((self.root / shard).read_text())
        self.assertEqual([w['id'] for w in registry['windows']], ['pkt-a'])
        self.assertEqual([w['id'] for w in sharded['windows']], ['other'])
        self.assertEqual(registry['evidence_sha256'],
                         {'packet/bodies.bin': digest})

    def test_shared_prefix_keeps_other_packet_rows(self):
        shard = 'research/byte-windows/s1.json'
        other = dict(window('pkt-writer', 500, 600),
                     evidence='research/work-items/OTHER/census.json')
        mine = dict(window('pkt-stale', 700, 800),
                    evidence='research/work-items/packet/census.json')
        (self.root / shard).write_text(json.dumps({'windows': [other, mine]}))
        self.write_registry([], [shard])
        register_census_delta.register(self.packet)
        sharded = json.loads((self.root / shard).read_text())
        self.assertEqual([w['id'] for w in sharded['windows']], ['pkt-writer'])
        registry = json.loads(self.registry_bytes())
        self.assertEqual([w['id'] for w in registry['windows']], ['pkt-a'])

    def test_malformed_registry_is_refused_before_any_write(self):
        shard = 'research/byte-windows/s1.json'
        (self.root / shard).write_text(json.dumps(
            {'windows': [window('pkt-old', 100, 200)]}))
        shard_bytes = (self.root / shard).read_bytes()
        cases = [
            # Repeated key: the first "windows" list is shadowed and the
            # rewrite would drop it permanently.
            ('{"windows": [%s], "windows": [], "shards": [%s],'
             ' "evidence_sha256": {}}'
             % (json.dumps(window('other', 1000, 1100)), json.dumps(shard)),
             'duplicate key'),
            (json.dumps({'windows': 'pkt-a', 'shards': [shard],
                         'evidence_sha256': {}}), 'not a list'),
            (json.dumps({'windows': [], 'shards': shard,
                         'evidence_sha256': {}}), 'not a list of paths'),
            (json.dumps({'windows': [], 'shards': [shard, shard],
                         'evidence_sha256': {}}), 'duplicate shard'),
            (json.dumps({'windows': [], 'shards': ['../outside.json'],
                         'evidence_sha256': {}}), 'outside the repository'),
            (json.dumps({'windows': [], 'shards': [shard],
                         'schema_version': 2, 'evidence_sha256': {}}),
             'unknown byte registry schema'),
            (json.dumps({'windows': [window('other', 1000, 1100),
                                     window('other', 2000, 2100)],
                         'shards': [shard], 'evidence_sha256': {}}),
             'duplicate window id other'),
            (json.dumps({'windows': [window('other', 1100, 1000)],
                         'shards': [shard], 'evidence_sha256': {}}),
             'malformed'),
            (json.dumps({'windows': [{'id': 'other', 'target': 'node115',
                                      'start': True, 'end': 1100}],
                         'shards': [shard], 'evidence_sha256': {}}),
             'malformed'),
            (json.dumps({'windows': [], 'shards': [shard],
                         'evidence_sha256': {'../x': 'a' * 64}}),
             'not repository-relative'),
            (json.dumps({'windows': [], 'shards': [shard],
                         'evidence_sha256': {'packet/x': 'not-a-digest'}}),
             'not a SHA-256'),
        ]
        for text, message in cases:
            with self.subTest(message=message):
                (self.root / 'research/byte-windows.json').write_text(text)
                with self.assertRaisesRegex(SystemExit, message):
                    register_census_delta.register(self.packet)
                self.assertEqual(self.registry_bytes(), text.encode())
                self.assertEqual((self.root / shard).read_bytes(), shard_bytes)

    def test_malformed_shard_is_refused_before_any_write(self):
        shard = 'research/byte-windows/s1.json'
        self.write_registry([], [shard])
        before = self.registry_bytes()
        cases = [
            ('{"windows": [], "windows": [%s]}'
             % json.dumps(window('other', 1000, 1100)), 'duplicate key'),
            (json.dumps({'windows': [], 'shards': ['research/x.json']}),
             'nested shards'),
            (json.dumps({'windows': [window('other', 1000, 1100),
                                     window('other', 2000, 2100)]}),
             'duplicate window id other'),
            (json.dumps({'data_windows': [window('pkt-data', 1, 2)],
                         'windows': []}), 'not replaced'),
            (json.dumps({'schema_version': 1}), 'no "windows" list'),
        ]
        for text, message in cases:
            with self.subTest(message=message):
                (self.root / shard).write_text(text)
                with self.assertRaisesRegex(SystemExit, message):
                    register_census_delta.register(self.packet)
                self.assertEqual(self.registry_bytes(), before)
                self.assertEqual((self.root / shard).read_text(), text)

    def test_escaping_shard_is_never_rewritten(self):
        outside = self.root.parent / (self.root.name + '-outside.json')
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        outside.write_text(json.dumps(
            {'windows': [window('pkt-old', 100, 200)]}))
        self.write_registry([], ['../' + outside.name])
        with self.assertRaisesRegex(SystemExit, 'outside the repository'):
            register_census_delta.register(self.packet)
        self.assertEqual(json.loads(outside.read_text())['windows'][0]['id'],
                         'pkt-old')

    def test_delta_inside_wide_registered_span_is_refused(self):
        # The narrow span shadows the wide one in start order; comparing
        # only immediate neighbours misses the overlap with the wide span.
        self.write_registry([window('wide', 0, 1000),
                             window('narrow', 500, 600)])
        self.write_packet([window('pkt-a', 700, 800)])
        with self.assertRaisesRegex(SystemExit, 'overlaps registered window wide'):
            register_census_delta.register(self.packet)

    def test_malformed_census_and_delta_are_refused(self):
        self.write_registry([window('other', 1000, 1100)])
        before = self.registry_bytes()
        (self.packet / 'census.json').write_text(
            '{"records": [], "records": [{"x": 1}]}')
        with self.assertRaisesRegex(SystemExit, 'duplicate key'):
            register_census_delta.register(self.packet)
        (self.packet / 'census.json').write_text('{"records": {}}')
        with self.assertRaisesRegex(SystemExit, '"records" list'):
            register_census_delta.register(self.packet)
        (self.packet / 'census.json').write_text('{"records": []}')
        for windows, evidence, message in [
                ([window('elsewhere', 100, 200)], {}, 'does not carry prefix'),
                ([window('pkt-a', 200, 100)], {}, 'malformed'),
                ([window('pkt-a', 100, 200)], {'/abs': 'a' * 64},
                 'not repository-relative'),
                ([window('pkt-a', 100, 200)], {'packet/x': 'zz'},
                 'not a SHA-256')]:
            with self.subTest(message=message):
                self.write_packet(windows, evidence=evidence)
                with self.assertRaisesRegex(SystemExit, message):
                    register_census_delta.register(self.packet)
        self.assertEqual(self.registry_bytes(), before)



class ExactShapeTests(unittest.TestCase):
    def test_subclass_shapes_refused(self):
        class Text(str):
            pass

        class Map(dict):
            pass

        digest = 'a' * 64
        valid = {'packet/x.json': digest}
        self.assertIs(register_census_delta._evidence(valid, 'delta'), valid)
        rows = [{'id': 'pkt-a', 'target': 'node115', 'start': 0, 'end': 1}]
        self.assertIs(register_census_delta._rows(rows, 'delta'), rows)
        for value in [Map(valid), {Text('packet/x.json'): digest},
                      {'packet/x.json': Text(digest)}]:
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(SystemExit):
                    register_census_delta._evidence(value, 'delta')
        for row in [Map(rows[0]), dict(rows[0], id=Text('pkt-a')),
                    dict(rows[0], target=Text('node115'))]:
            with self.subTest(row=type(row).__name__):
                with self.assertRaises(SystemExit):
                    register_census_delta._rows([row], 'delta')

if __name__ == '__main__':
    unittest.main()
