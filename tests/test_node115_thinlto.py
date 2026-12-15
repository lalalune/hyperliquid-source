"""The ThinLTO helper must glob for the crate it actually built."""
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import node115_thinlto as subject


def fake_run(args, cwd=None, check=None):
    crate = None
    for index, arg in enumerate(args):
        if arg == '--crate-name':
            crate = args[index + 1]
        elif arg.startswith('--crate-name='):
            crate = arg.split('=', 1)[1]
    if crate:
        (Path(cwd) / f'{crate}.{crate}.0.rcgu.o').write_bytes(b'OBJ-' + crate.encode())
    return mock.Mock(returncode=0)


class CrateNameTests(unittest.TestCase):
    def build(self, flags):
        with mock.patch.object(subject.subprocess, 'run', fake_run):
            return subject.build_objects('src.rs', flags)

    def test_plain_and_equals_forms_build_the_named_crate(self):
        self.assertEqual(self.build(['--crate-name', 'good']), [b'OBJ-good'])
        self.assertEqual(self.build(['+1.95.0', '--crate-name=good']), [b'OBJ-good'])

    def test_flags_are_read_exactly(self):
        class LyingList(list):
            def __iter__(self):
                return iter(['--crate-name', 'real'])

        class LyingStr(str):
            pass

        for flags in (LyingList(['--crate-name', 'stored']),
                      ['--crate-name', LyingStr('good')],
                      ('--crate-name', 'good')):
            with self.assertRaisesRegex(ValueError, 'exact strings'):
                self.build(flags)

    def test_ambiguous_or_missing_crate_name_is_refused(self):
        for flags in (['--crate-name', 'first', '--crate-name', 'second'],
                      ['--crate-name=first', '--crate-name', 'second'],
                      [],
                      ['--crate-name'],
                      ['--crate-name='],
                      ['--crate-name', 'a/b'],
                      ['--crate-name', '*']):
            with self.assertRaises(ValueError):
                self.build(flags)


if __name__ == '__main__':
    unittest.main()
