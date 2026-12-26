import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from doctor import probe, probe_gnu, report


GNU = {'objdump': 'GNU objdump (GNU Binutils) 2.44', 'readelf': 'GNU readelf (GNU Binutils) 2.44'}
LLVM = {'objdump': 'Apple LLVM version 21.0.0', 'readelf': 'LLVM (http://llvm.org/):'}


class GnuBinutilsProbe(unittest.TestCase):
    def path_with(self, versions):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        for name, line in versions.items():
            tool = Path(directory.name) / name
            tool.write_text(f'#!/bin/sh\necho "{line}"\n')
            tool.chmod(0o755)
        return mock.patch.dict(os.environ, {'PATH': directory.name})

    def test_gnu_tools_are_available(self):
        with self.path_with(GNU):
            for name in GNU:
                result = probe_gnu(name)
                self.assertTrue(result['available'])
                self.assertEqual(result['version'], GNU[name])
                self.assertNotIn('hint', result)

    def test_llvm_tools_under_gnu_names_are_rejected(self):
        with self.path_with(LLVM):
            for name in LLVM:
                result = probe_gnu(name)
                self.assertFalse(result['available'])
                self.assertEqual(result['version'], LLVM[name])
                self.assertIn('binutils', result['hint'])

    def test_missing_tools_are_rejected(self):
        with self.path_with({}):
            for name in GNU:
                result = probe_gnu(name)
                self.assertFalse(result['available'])
                self.assertIn('hint', result)

    def test_non_utf8_version_output_does_not_crash_probe(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        tool = Path(directory.name) / 'objdump'
        tool.write_bytes(b'#!/bin/sh\nprintf "\\351 GNU objdump 2.44\\n"\n')
        tool.chmod(0o755)
        result = probe('objdump', [str(tool), '--version'])
        self.assertTrue(result['available'])
        self.assertIn('GNU objdump', result['version'])

    def test_report_requires_both_gnu_tools(self):
        def required(versions):
            with mock.patch('doctor.probe', side_effect=lambda name, command, env=None: {'name': name, 'available': True, 'version': versions.get(name, 'ok')}):
                return report()

        self.assertTrue(required(GNU)['analysis_ready'])
        self.assertFalse(required({**GNU, 'readelf': LLVM['readelf']})['analysis_ready'])
        self.assertFalse(required({**GNU, 'objdump': LLVM['objdump']})['analysis_ready'])
        names = [tool['name'] for tool in required(GNU)['required_tools']]
        self.assertIn('objdump', names)
        self.assertIn('readelf', names)

    def test_gnu_banner_with_trailing_garbage_is_rejected(self):
        # Identity is the canonical banner read whole (the grammar
        # gnu_binutils.validated_banner enforces for cross-checks):
        # a shim printing the banner prefix plus garbage glued to
        # the version, fused into the parenthetical, or trailing
        # extra words is not the GNU tool it names.
        for line in ('GNU objdump (GNU Binutils) 2.44evil',
                     'GNU objdump (GNU Binutils) 2.44 extra words',
                     'GNU objdump (GNU BinutilsXYZ) 2.44',
                     'GNU readelf (GNU Binutils) 2.44evil'):
            name = line.split()[1]
            with self.subTest(line=line):
                with self.path_with({name: line}):
                    result = probe_gnu(name)
                self.assertFalse(result['available'])
                self.assertIn('binutils', result['hint'])

    def test_canonical_gnu_banner_spellings_are_available(self):
        for line in ('GNU objdump (GNU Binutils for Ubuntu) 2.42',
                     'GNU objdump 2.44',
                     'GNU objdump (GNU Binutils) 2.44.1'):
            with self.subTest(line=line):
                with self.path_with({'objdump': line}):
                    result = probe_gnu('objdump')
                self.assertTrue(result['available'])
                self.assertEqual(result['version'], line)


if __name__ == '__main__':
    unittest.main()
