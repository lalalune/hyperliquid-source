"""Keep export filename normalization narrower than evidence content."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from evidence_exports import comparable_export


class ExportComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def test_only_header_filename_may_differ(self):
        a = self.write('a.objdump.txt', b'\n/a/node:     file format elf64-x86-64\n10: 90 nop\n')
        b = self.write('b.objdump.txt', b'\n/b/node:     file format elf64-x86-64\n10: 90 nop\n')
        self.assertEqual(comparable_export(a), comparable_export(b))
        for mutation in [b.read_bytes().replace(b'90', b'91'),
                         b.read_bytes().replace(b'elf64', b'elf32')]:
            b.write_bytes(mutation)
            self.assertNotEqual(comparable_export(a), comparable_export(b))

    def test_manifest_is_authenticated_before_normalization(self):
        manifests = []
        for name in ['a', 'b']:
            p = self.write(name + '/body.objdump.txt',
                           ('/' + name + ': file format elf64-x86-64\n10: 90 nop\n').encode())
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            manifests.append(self.write(name + '/MANIFEST.sha256',
                                        (digest + '  body.objdump.txt\n').encode()))
        self.assertEqual(comparable_export(manifests[0]), comparable_export(manifests[1]))
        (manifests[1].parent / 'body.objdump.txt').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            comparable_export(manifests[1])

    def test_manifest_entry_cannot_escape_its_directory(self):
        outside = self.write('outside.txt', b'outside evidence')
        digest = hashlib.sha256(outside.read_bytes()).hexdigest()
        manifest = self.write('packet/MANIFEST.sha256',
                              (digest + '  ../outside.txt\n').encode())
        with self.assertRaisesRegex(ValueError, 'escapes its directory'):
            comparable_export(manifest)

    def test_malformed_manifest_rows_are_refused_exactly(self):
        body = self.write('packet/a.txt', b'evidence')
        (self.root / 'packet/sub').mkdir()
        digest = hashlib.sha256(b'evidence').hexdigest()
        manifest = self.root / 'packet/MANIFEST.sha256'
        malformed = [
            digest + '  a.txt\n\n',          # blank row
            digest + ' *a.txt\n',            # binary-mode marker
            digest + '   a.txt\n',           # three-space separator
            digest.upper() + '  a.txt\n',    # non-canonical digest
            'abc  a.txt\n',                  # short digest
            digest + '  \n',                 # empty name
            digest + '  ' + str(body) + '\n',  # absolute entry name
        ]
        for text in malformed:
            manifest.write_text(text)
            with self.assertRaisesRegex(ValueError, 'malformed'):
                comparable_export(manifest)
        for name in ('sub', '.'):
            manifest.write_text(digest + '  ' + name + '\n')
            with self.assertRaisesRegex(ValueError, 'regular file'):
                comparable_export(manifest)
        for text in (digest + '  a.txt\n' + digest + '  a.txt\n',
                     digest + '  a.txt\n' + digest + '  ./a.txt\n'):
            manifest.write_text(text)
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                comparable_export(manifest)
        # The canonical row still authenticates and normalizes.
        manifest.write_text(digest + '  a.txt\n')
        self.assertEqual(comparable_export(manifest),
                         (hashlib.sha256(b'evidence').hexdigest()
                          + '  a.txt\n').encode())

    def test_non_disassembly_exports_remain_byte_exact(self):
        a = self.write('a.txt', b'/a: file format elf64-x86-64\n')
        self.assertEqual(comparable_export(a), a.read_bytes())


if __name__ == '__main__':
    unittest.main()
