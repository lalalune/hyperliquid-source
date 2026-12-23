from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from doctor import probe


class LlvmVersionLine(unittest.TestCase):
    def tool(self, output):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        tool = Path(directory.name) / 'llvm-objdump'
        tool.write_text('#!/bin/sh\ncat <<\'EOF\'\n' + output + 'EOF\n')
        tool.chmod(0o755)
        return str(tool)

    def test_banner_is_not_reported_as_the_version(self):
        # Real llvm-objdump --version: banner first, version second.
        path = self.tool(
            'LLVM (http://llvm.org/):\n'
            '  LLVM version 18.1.3\n'
            '  Optimized build.\n')
        result = probe('llvm-objdump', [path, '--version'])
        self.assertTrue(result['available'])
        self.assertEqual(result['version'], 'LLVM version 18.1.3')

    def test_homebrew_banner_variant(self):
        path = self.tool(
            'Homebrew LLVM version 19.1.7\n'
            '  Optimized build.\n')
        result = probe('llvm-objdump', [path, '--version'])
        self.assertTrue(result['available'])
        self.assertEqual(result['version'], 'Homebrew LLVM version 19.1.7')

    def test_unidentified_tool_still_shows_its_first_line(self):
        path = self.tool('some other tool 1.0\n')
        result = probe('llvm-objdump', [path, '--version'])
        self.assertFalse(result['available'])
        self.assertEqual(result['version'], 'some other tool 1.0')


if __name__ == '__main__':
    unittest.main()
