"""Superscript COM/LPT spellings are Windows reserved device names too."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    'artifacts', Path(__file__).resolve().parents[1] / 'tools/artifacts.py')
artifacts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifacts)


class SuperscriptReservedNameTests(unittest.TestCase):
    def test_superscript_device_names_are_refused(self):
        for name in ('bin/com\u00b9.log', 'bin/LPT\u00b2', 'com\u00b3.txt',
                     'lpt\u00b9.tar.gz'):
            with self.assertRaises(ValueError, msg=name):
                artifacts.canonical_manifest_path(name)

    def test_lookalikes_still_load(self):
        for name in ('bin/com10.log', 'bin/console', 'bin/null.txt',
                     'bin/com\u2074.log'):
            self.assertEqual(
                artifacts.canonical_manifest_path(name).as_posix(), name)


if __name__ == '__main__':
    unittest.main()
