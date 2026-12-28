"""A bare LLVM_OBJDUMP name is a PATH lookup, never the cwd file."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from doctor import locate_llvm  # noqa: E402


@unittest.skipUnless(os.name == 'posix', 'PATH lookup spelling is POSIX here')
class LocateLlvmBareNameTests(unittest.TestCase):
    def tool(self, directory):
        path = Path(directory) / 'llvm-objdump'
        path.write_text('#!/bin/sh\necho LLVM version 18.1.3\n')
        path.chmod(0o755)
        return path

    def test_cwd_file_does_not_answer_for_a_bare_name(self):
        with tempfile.TemporaryDirectory() as cwd, \
                tempfile.TemporaryDirectory() as empty:
            self.tool(cwd)
            with mock.patch.dict(os.environ, {
                    'LLVM_OBJDUMP': 'llvm-objdump', 'PATH': empty}):
                previous = os.getcwd()
                os.chdir(cwd)
                try:
                    self.assertIsNone(locate_llvm())
                finally:
                    os.chdir(previous)

    def test_bare_name_resolves_through_path(self):
        with tempfile.TemporaryDirectory() as cwd, \
                tempfile.TemporaryDirectory() as bindir:
            self.tool(cwd)
            expected = self.tool(bindir)
            with mock.patch.dict(os.environ, {
                    'LLVM_OBJDUMP': 'llvm-objdump', 'PATH': bindir}):
                previous = os.getcwd()
                os.chdir(cwd)
                try:
                    self.assertEqual(locate_llvm(), str(expected))
                finally:
                    os.chdir(previous)


if __name__ == '__main__':
    unittest.main()
