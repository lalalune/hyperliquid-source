"""Controls for catalogue regeneration write targets.

The generated catalogue files are committed records written in place, so a
symlinked or hardlinked output name must not redirect regeneration onto
the linked file (the pinned binary included), and --check must not
certify bytes outside the repository.
"""
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue


class CatalogueWriteTargetTests(unittest.TestCase):
    def run_main(self, root, generated, *argv):
        saved = (catalogue.ROOT, catalogue.generate, sys.argv)
        catalogue.ROOT = root
        catalogue.generate = lambda: generated
        sys.argv = ['catalogue.py', *argv]
        try:
            catalogue.main()
        finally:
            catalogue.ROOT, catalogue.generate, sys.argv = saved

    def test_symlinked_and_hardlinked_outputs_are_refused(self):
        with tempfile.TemporaryDirectory() as folder, \
                tempfile.TemporaryDirectory() as elsewhere:
            root, outside = Path(folder), Path(elsewhere)
            linked = outside / 'linked.txt'
            linked.write_text('pinned\n')
            (root / 'README.md').symlink_to(linked)
            hard = outside / 'hard.txt'
            hard.write_text('hard-pinned\n')
            os.link(hard, root / 'docs.md')
            # Each spelling alone, so neither refusal can mask the other:
            # the symlink case must fail on README.md with docs.md absent
            # from the generated set, and the hardlink case must fail on
            # docs.md with the symlink removed.
            for argv in ((), ('--check',)):
                with self.subTest(spelling='symlink', argv=argv), \
                        self.assertRaisesRegex(ValueError, 'not a plain file'):
                    self.run_main(root, {'README.md': 'generated\n'}, *argv)
            (root / 'README.md').unlink()
            for argv in ((), ('--check',)):
                with self.subTest(spelling='hardlink', argv=argv), \
                        self.assertRaisesRegex(ValueError, 'not a plain file'):
                    self.run_main(root, {'docs.md': 'generated\n'}, *argv)
            # Neither linked file was written through, in either mode.
            self.assertEqual(linked.read_text(), 'pinned\n')
            self.assertEqual(hard.read_text(), 'hard-pinned\n')

    def test_symlinked_parent_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as folder, \
                tempfile.TemporaryDirectory() as elsewhere:
            root, outside = Path(folder), Path(elsewhere)
            (root / 'docs').symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'escapes the repository'):
                self.run_main(root, {'docs/PROGRESS.md': 'generated\n'})
            self.assertFalse((outside / 'PROGRESS.md').exists())

    def test_plain_outputs_still_write_and_check(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            generated = {'README.md': 'generated\n',
                         'docs/PROGRESS.md': 'progress\n'}
            self.run_main(root, generated)
            self.assertEqual((root / 'README.md').read_text(), 'generated\n')
            self.assertEqual((root / 'docs/PROGRESS.md').read_text(),
                             'progress\n')
            self.run_main(root, generated, '--check')


if __name__ == '__main__':
    unittest.main()
