"""A manifest entry must start a physical LF line, not follow a form feed."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from evidence_exports import comparable_export


class ManifestLineSeparatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.rows = []
        for name in ('body.txt', 'other.txt'):
            body = self.root / name
            body.write_bytes(name.encode())
            self.rows.append(
                hashlib.sha256(body.read_bytes()).hexdigest() + '  ' + name)
        self.manifest = self.root / 'MANIFEST.sha256'

    def test_lf_and_crlf_manifests_still_authenticate(self):
        for ending in ('\n', '\r\n'):
            self.manifest.write_bytes(
                (ending.join(self.rows) + ending).encode())
            self.assertEqual(
                comparable_export(self.manifest),
                ('\n'.join(self.rows) + '\n').encode())

    def test_entry_after_unicode_separator_is_not_a_row(self):
        # splitlines() breaks at each of these, so the second entry was
        # authenticated as its own row even though the physical line
        # names a file canonical_manifest_path refuses.
        for separator in ('\x0c', '\x0b', '\x85', '\u2028', '\u2029'):
            self.manifest.write_bytes(
                (self.rows[0] + separator + self.rows[1] + '\n').encode())
            with self.assertRaises(ValueError):
                comparable_export(self.manifest)


if __name__ == '__main__':
    unittest.main()
