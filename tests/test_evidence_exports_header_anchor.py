"""Only the leading objdump header filename may be normalized away."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from evidence_exports import comparable_export


class HeaderAnchorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_later_file_format_text_remains_exact(self):
        a = self.write('a.objdump.txt',
                       b'\n/a/node:     file format elf64-x86-64\n'
                       b'10: 90 nop # alpha: file format x\n')
        b = self.write('b.objdump.txt',
                       b'\n/b/node:     file format elf64-x86-64\n'
                       b'10: 90 nop # beta: file format x\n')
        self.assertNotEqual(comparable_export(a), comparable_export(b))

    def test_leading_header_filename_still_normalized(self):
        for prefix in (b'', b'\n', b'\r\n'):
            with self.subTest(prefix=prefix):
                a = self.write('a.objdump.txt',
                               prefix + b'/a/node: file format elf64-x86-64\n10: 90 nop\n')
                b = self.write('b.objdump.txt',
                               prefix + b'/b/node: file format elf64-x86-64\n10: 90 nop\n')
                self.assertEqual(comparable_export(a), comparable_export(b))


if __name__ == '__main__':
    unittest.main()
