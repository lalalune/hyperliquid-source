"""One canonical entry identity across both manifest readers.

provenance/artifacts.json (artifacts.load_manifest) and each packet's
MANIFEST.sha256 (evidence_exports.comparable_export) each refused an
exact repeated name, but alternate spellings of one file -- './body.txt'
beside 'body.txt', 'sub/../body.txt', 'bin//node', a backslash or colon
that only separates on Windows -- entered twice or slipped past the
exact-match signature pairing, and an empty export manifest compared
equal to every other empty export. Both readers now share
artifacts.canonical_manifest_path / manifest_path_key.
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unicodedata
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import artifacts
from evidence_exports import comparable_export

SHA = '0' * 64


class EvidenceManifestIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'sub').mkdir()
        self.body = self.root / 'body.txt'
        self.body.write_bytes(b'evidence')
        self.digest = hashlib.sha256(b'evidence').hexdigest()
        self.manifest = self.root / 'MANIFEST.sha256'

    def refuse(self, text, pattern):
        self.manifest.write_bytes(
            text if isinstance(text, bytes) else text.encode())
        before = self.manifest.read_bytes()
        with self.assertRaisesRegex(ValueError, pattern):
            comparable_export(self.manifest)
        self.assertEqual(self.manifest.read_bytes(), before)
        self.assertEqual(self.body.read_bytes(), b'evidence')

    def test_canonical_manifest_compares_byte_identically(self):
        (self.root / 'sub/note.txt').write_bytes(b'note')
        note = hashlib.sha256(b'note').hexdigest()
        self.manifest.write_text(
            f'{self.digest}  body.txt\n{note}  sub/note.txt\n')
        self.assertEqual(
            comparable_export(self.manifest),
            f'{self.digest}  body.txt\n{note}  sub/note.txt\n'.encode())

    def test_respelled_entries_are_refused(self):
        for name in ('./body.txt', 'sub/../body.txt', 'body.txt/',
                     'sub//../body.txt', '.\\body.txt', 'C:body.txt',
                     'body.txt:stream', 'body.txt.', 'body.txt ',
                     ' body.txt', '/body.txt', '../body.txt',
                     'CON', 'sub/nul.txt', 'sub/Com1.log', 'sub/lpt9',
                     'sub/aux.tar.gz', 'sub/con .txt', 'sub/a<b.txt',
                     'sub/a|b.txt', 'sub/a?b.txt', 'sub/a*b.txt',
                     'sub/a"b.txt', 'sub/a>b.txt'):
            with self.subTest(name=name):
                self.refuse(f'{self.digest}  {name}\n',
                            'canonical path|escapes its directory')

    def test_duplicate_identities_are_refused(self):
        (self.root / 'BODY.txt').write_bytes(b'evidence')
        self.refuse(
            f'{self.digest}  body.txt\n{self.digest}  BODY.txt\n',
            'duplicated')
        nfc = unicodedata.normalize('NFC', 'café.txt')
        nfd = unicodedata.normalize('NFD', 'café.txt')
        (self.root / nfc).write_bytes(b'evidence')
        (self.root / nfd).write_bytes(b'evidence')
        self.refuse(
            f'{self.digest}  {nfc}\n{self.digest}  {nfd}\n', 'duplicated')

    def test_symlink_alias_is_a_duplicate(self):
        (self.root / 'link.txt').symlink_to(self.body)
        self.refuse(
            f'{self.digest}  body.txt\n{self.digest}  link.txt\n',
            'duplicated')

    def test_empty_and_malformed_manifests_are_refused(self):
        self.refuse(b'', 'empty')
        self.refuse(b'\xff\xfe\n', 'not valid UTF-8')
        for digest in (self.digest.upper(), self.digest[:63],
                       'z' * 64, ''):
            with self.subTest(digest=digest):
                self.refuse(f'{digest}  body.txt\n', 'malformed')

    def test_non_file_and_self_entries_are_refused(self):
        self.refuse(f'{self.digest}  sub\n', 'not a file')
        self.refuse(f'{self.digest}  missing.txt\n', 'not a file')
        self.refuse(f'{self.digest}  MANIFEST.sha256\n', 'lists itself')


class ArtifactManifestIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'provenance').mkdir()
        self.manifest = self.root / 'provenance/artifacts.json'

    def item(self, path):
        return {'path': path, 'size': 1, 'sha256': SHA}

    def refuse(self, text, pattern):
        self.manifest.write_text(text)
        before = self.manifest.read_bytes()
        with self.assertRaisesRegex(ValueError, pattern):
            artifacts.load_manifest(self.root)
        self.assertEqual(self.manifest.read_bytes(), before)

    def load(self, files, **extra):
        manifest = {'signing_fingerprint': 'X', 'files': files, **extra}
        self.manifest.write_text(json.dumps(manifest))
        return artifacts.load_manifest(self.root)

    def test_canonical_manifest_loads_unchanged(self):
        files = [self.item('bin/node'), self.item('bin/node.asc')]
        manifest = self.load(files)
        self.assertEqual(manifest['files'], files)
        self.assertEqual(
            artifacts.signature_pairs(manifest),
            [('bin/node', 'bin/node.asc')])
        self.assertEqual(
            artifacts.manifest_item(self.root, 'bin/node')['path'],
            'bin/node')

    def test_reserved_lookalikes_still_load(self):
        # Only the exact reserved stem is a device name on Windows;
        # longer stems and two-digit ports are ordinary files there.
        files = [self.item(path) for path in (
            'bin/console', 'bin/conman.txt', 'bin/com10.log',
            'bin/auxiliary', 'bin/null.txt', 'bin/lpt10')]
        manifest = self.load(files)
        self.assertEqual(manifest['files'], files)

    def test_live_manifest_loads_with_canonical_paths(self):
        live = Path(__file__).resolve().parents[1] / 'provenance/artifacts.json'
        if not live.is_file():
            self.skipTest('live provenance/artifacts.json not present')
        manifest = artifacts.load_manifest(live.parents[1])
        for item in manifest['files']:
            self.assertEqual(
                artifacts.canonical_manifest_path(item['path']).as_posix(),
                item['path'])

    def test_respelled_paths_are_refused_at_load(self):
        for path in ('./bin/node', 'bin//node', 'bin/./node', 'bin/node/',
                     'bin\\node', 'bin\\..\\outside', 'C:node',
                     'bin/node:stream', 'bin/node.', 'bin/node ',
                     'bin/CON', 'bin/nul.txt', 'bin/com1.log', 'bin/LPT9',
                     'bin/aux.tar.gz', 'bin/prn', 'bin/conin$',
                     'bin/a<b', 'bin/a|b', 'bin/a?b', 'bin/a*b',
                     'bin/a"b', 'bin/a>b'):
            with self.subTest(path=path):
                self.refuse(
                    json.dumps({'signing_fingerprint': 'X',
                                'files': [self.item(path)]}),
                    'Invalid artifact path|escapes repository root')

    def test_duplicate_identities_are_refused_at_load(self):
        for pair in (('bin/node', 'BIN/NODE'),
                     (unicodedata.normalize('NFC', 'bin/café'),
                      unicodedata.normalize('NFD', 'bin/café'))):
            with self.subTest(pair=pair):
                self.refuse(
                    json.dumps({'signing_fingerprint': 'X',
                                'files': [self.item(p) for p in pair]}),
                    'Duplicate path')

    def test_non_finite_numbers_are_refused_at_load(self):
        item = json.dumps(self.item('bin/node'))
        for extra in ('"extra": NaN', '"extra": Infinity',
                      '"extra": -Infinity', '"extra": 1e999',
                      '"schema_version": NaN'):
            with self.subTest(extra=extra):
                self.refuse(
                    '{"signing_fingerprint": "X", %s, "files": [%s]}'
                    % (extra, item),
                    'not JSON|not finite')

    def test_present_fingerprint_must_be_a_non_empty_string(self):
        for fingerprint in (123, '', None, True):
            with self.subTest(fingerprint=fingerprint):
                self.refuse(
                    json.dumps({'signing_fingerprint': fingerprint,
                                'files': [self.item('bin/node')]}),
                    'Invalid artifact manifest')
        # Absence stays main()'s gate, so record-shape readers still load.
        self.manifest.write_text(
            json.dumps({'files': [self.item('bin/node')]}))
        self.assertEqual(
            artifacts.load_manifest(self.root)['files'][0]['path'],
            'bin/node')


if __name__ == '__main__':
    unittest.main()
