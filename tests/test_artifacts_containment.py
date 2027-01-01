"""Artifact paths must stay inside the repository after symlink resolution.

The manifest path check was lexical only, so a symlinked parent
directory let fetch write recovered bytes outside the repository and a
symlinked artifact file let verify authenticate bytes the repository
does not hold. The manifest itself could likewise be a link outside.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'artifacts_containment', Path(__file__).resolve().parents[1] / 'tools/artifacts.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / 'repo'
        self.root.mkdir()
        self.outside = self.base / 'outside'
        self.outside.mkdir()
        self.source = self.base / 'source'
        self.source.write_bytes(b'good')
        self.item = {'path': 'bin/node', 'size': 4,
                     'sha256': hashlib.sha256(b'good').hexdigest(),
                     'recovery_url': self.source.as_uri()}

    def write_manifest(self, files):
        manifest = self.root / 'provenance/artifacts.json'
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps(
            {'signing_fingerprint': 'X', 'files': files}))

    def test_fetch_through_symlinked_parent_writes_nothing_outside(self):
        (self.root / 'bin').symlink_to(self.outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.fetch_one(self.root, self.item)
        self.assertEqual(list(sorted(self.outside.iterdir())), [])

    def test_fetch_symlinked_file_to_outside_refused_even_with_good_bytes(self):
        victim = self.outside / 'victim'
        victim.write_bytes(b'good')
        (self.root / 'bin').mkdir()
        (self.root / 'bin/node').symlink_to(victim)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.fetch_one(self.root, self.item)
        self.assertEqual(victim.read_bytes(), b'good')

    def test_fetch_broken_symlink_to_outside_refused(self):
        (self.root / 'bin').mkdir()
        (self.root / 'bin/node').symlink_to(self.outside / 'target')
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.fetch_one(self.root, self.item)
        self.assertFalse((self.outside / 'target').exists())

    def test_manifest_symlinked_outside_refused(self):
        external = self.outside / 'artifacts.json'
        external.write_text(json.dumps(
            {'signing_fingerprint': 'X', 'files': [self.item]}))
        (self.root / 'provenance').mkdir()
        (self.root / 'provenance/artifacts.json').symlink_to(external)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.load_manifest(self.root)

    def test_manifest_directory_symlinked_outside_refused(self):
        (self.outside / 'artifacts.json').write_text(json.dumps(
            {'signing_fingerprint': 'X', 'files': [self.item]}))
        (self.root / 'provenance').symlink_to(
            self.outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.load_manifest(self.root)

    def test_case_folded_duplicate_paths_rejected(self):
        self.write_manifest([self.item, dict(self.item, path='Bin/Node')])
        with self.assertRaisesRegex(ValueError, 'Duplicate path'):
            a.load_manifest(self.root)

    def test_root_itself_is_not_an_artifact_path(self):
        self.write_manifest([dict(self.item, path='.')])
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.load_manifest(self.root)

    def test_manifest_item_refuses_symlink_escape(self):
        self.write_manifest([self.item])
        victim = self.outside / 'victim'
        victim.write_bytes(b'good')
        (self.root / 'bin').mkdir()
        (self.root / 'bin/node').symlink_to(victim)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.manifest_item(self.root, 'bin/node')

    def test_pinned_pair_symlink_outside_refused(self):
        for left, right in a.PAIRS:
            for relative in (left, right):
                path = self.root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'good')
        reference = self.root / a.PAIRS[0][1]
        reference.unlink()
        external = self.outside / 'pub_key.asc'
        external.write_bytes(b'good')
        reference.symlink_to(external)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            a.verify_pinned_pairs(self.root)

    def test_signature_key_symlink_outside_refused_before_gpg(self):
        (self.root / 'artifacts/keys').mkdir(parents=True)
        (self.root / 'artifacts/node').mkdir(parents=True)
        (self.root / 'artifacts/node/hl-node').write_bytes(b'x')
        (self.root / 'artifacts/node/hl-node.asc').write_bytes(b'x')
        external = self.outside / 'pub_key.asc'
        external.write_bytes(b'key')
        (self.root / 'artifacts/keys/pub_key.asc').symlink_to(external)
        manifest = {'signing_fingerprint': 'A' * 40, 'files': [
            {'path': 'artifacts/node/hl-node'},
            {'path': 'artifacts/node/hl-node.asc'},
            {'path': 'artifacts/keys/pub_key.asc'}]}
        with patch.object(a.subprocess, 'run',
                          side_effect=AssertionError('gpg must not run')):
            with self.assertRaisesRegex(ValueError, 'escapes repository root'):
                a.verify_signatures(self.root, manifest)

    def test_in_repository_symlink_still_usable(self):
        (self.root / 'real').mkdir()
        (self.root / 'real/node').write_bytes(b'good')
        (self.root / 'bin').mkdir()
        (self.root / 'bin/node').symlink_to(self.root / 'real/node')
        a.fetch_one(self.root, self.item)
        a.check(self.root / 'bin/node', self.item)

    def test_fetch_into_in_repository_symlinked_directory(self):
        (self.root / 'real').mkdir()
        (self.root / 'bin').symlink_to(
            self.root / 'real', target_is_directory=True)
        a.fetch_one(self.root, self.item)
        self.assertEqual((self.root / 'real/node').read_bytes(), b'good')

    def test_valid_manifest_and_fetch_unchanged(self):
        self.write_manifest([self.item])
        manifest = a.load_manifest(self.root)
        self.assertEqual(manifest['files'], [self.item])
        self.assertEqual(a.manifest_item(self.root, 'bin/node'), self.item)
        a.fetch_one(self.root, self.item)
        self.assertEqual((self.root / 'bin/node').read_bytes(), b'good')
        a.check(self.root / 'bin/node', self.item)


if __name__ == '__main__':
    unittest.main()
