from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from doctor import probe


class DoctorVersionIdentity(unittest.TestCase):
    def tool(self, name, line):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        tool = Path(directory.name) / name
        tool.write_text(f'#!/bin/sh\necho "{line}"\n')
        tool.chmod(0o755)
        return str(tool)

    def test_glued_garbage_is_not_an_identity(self):
        cases = [
            ('python', 'Python 3.12evil'),
            ('git', 'git version 2.44.0evil'),
            ('git', 'git version 2.44 extra words'),
            ('gpg', 'gpg (GnuPG) 2.4evil'),
            ('java', 'openjdk version "21evil'),
            ('java', 'openjdk version "21.0.3evil"'),
            ('llvm-objdump', 'LLVM version 18evil'),
            ('rg', 'ripgrep 14.1.0.9'),
            ('git-lfs', 'git-lfs/3.4.1.5'),
        ]
        for name, line in cases:
            with self.subTest(name=name, line=line):
                result = probe(name, [self.tool(name, line), '--version'])
                self.assertFalse(result['available'])

    def test_canonical_banners_still_identify(self):
        cases = [
            ('python', 'Python 3.12.4'),
            ('python', 'Python 3.13.0rc2'),
            ('git', 'git version 2.44.0'),
            ('git', 'git version 2.44.0.windows.1'),
            ('git', 'git version 2.39.3 (Apple Git-146)'),
            ('gpg', 'gpg (GnuPG) 2.4.5'),
            ('java', 'openjdk version "21.0.3" 2024-04-16'),
            ('java', 'java version "1.8.0_401"'),
            ('llvm-objdump', 'LLVM version 18.1.3'),
            ('rg', 'ripgrep 14.1.0'),
            ('git-lfs', 'git-lfs/3.4.1 (GitHub; darwin arm64; go 1.21.7)'),
        ]
        for name, line in cases:
            with self.subTest(name=name, line=line):
                result = probe(name, [self.tool(name, line), '--version'])
                self.assertTrue(result['available'])

    def test_gnu_banner_glued_garbage_is_not_an_identity(self):
        for line in ('GNU objdump (GNU Binutils) 2.44evil',
                     'GNU objdump (GNU Binutils) 2.44 extra words',
                     'GNU objdump (GNU BinutilsXYZ) 2.44'):
            with self.subTest(line=line):
                result = probe('objdump', [self.tool('objdump', line), '--version'])
                self.assertFalse(result['available'])
        result = probe('objdump', [self.tool(
            'objdump', 'GNU objdump (GNU Binutils) 2.44'), '--version'])
        self.assertTrue(result['available'])


if __name__ == '__main__':
    unittest.main()
