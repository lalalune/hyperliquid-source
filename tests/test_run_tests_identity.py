"""Inventory, selection and routing identity controls for tools/run_tests.py."""
import argparse
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / 'tools/run_tests.py'
spec = importlib.util.spec_from_file_location('isolated_runner_identity', RUNNER)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

UNIT = "import unittest\nclass T(unittest.TestCase):\n    def test_x(self): pass\n"


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.tests = self.folder / 'tests'
        self.tests.mkdir()

    def write(self, name, source=UNIT):
        path = self.tests / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(source, bytes):
            path.write_bytes(source)
        else:
            path.write_text(source)
        return path

    def route(self, name, source):
        path = self.write(name, source)
        return runner.test_command([sys.executable], self.tests, path)

    def test_inventory_refuses_entries_that_are_not_one_regular_file(self):
        self.write('test_a.py')
        # Positive control: valid names and undiscovered helper spellings.
        self.write('Test_upper.py')
        self.write('test-with-dash.py', 'raise RuntimeError\n')
        self.write('helper.py', 'raise RuntimeError\n')
        self.assertEqual([p.name for p in runner.test_files(self.tests)],
                         ['Test_upper.py', 'test_a.py'])
        self.assertEqual([p.name for p in runner.test_files(str(self.tests))],
                         ['Test_upper.py', 'test_a.py'])
        makers = [
            ('dangling symlink',
             lambda: os.symlink(self.folder / 'gone.py',
                                self.tests / 'test_gone.py')),
            ('directory', lambda: (self.tests / 'test_dir.py').mkdir()),
            ('uppercase extension', lambda: self.write('test_extension.PY')),
            ('nested dangling symlink',
             lambda: (self.tests / 'sub').mkdir() or os.symlink(
                 self.folder / 'gone.py', self.tests / 'sub/test_gone.py')),
        ]
        if hasattr(os, 'mkfifo'):
            makers.append(('fifo',
                           lambda: os.mkfifo(self.tests / 'test_fifo.py')))
        for label, make in makers:
            with self.subTest(label=label):
                make()
                with self.assertRaises(ValueError):
                    runner.test_files(self.tests)
                for path in sorted(self.tests.rglob('test_*')):
                    if path.name not in ('test_a.py', 'test-with-dash.py'):
                        if path.is_dir() and not path.is_symlink():
                            path.rmdir()
                        else:
                            path.unlink()
                sub = self.tests / 'sub'
                if sub.exists():
                    sub.rmdir()

    @unittest.skipUnless(os.name == 'posix', 'POSIX link identity')
    def test_inventory_refuses_aliases_escapes_and_respellings(self):
        target = self.write('test_a.py')
        outside = self.folder / 'outside.py'
        outside.write_text(UNIT)
        cases = [
            ('hardlink alias', lambda: os.link(target, self.tests / 'test_b.py')),
            ('symlink alias',
             lambda: os.symlink(target, self.tests / 'test_b.py')),
            ('symlink escape',
             lambda: os.symlink(outside, self.tests / 'test_b.py')),
            ('symlinked directory',
             lambda: os.symlink(self.tests, self.tests / 'linked')),
        ]
        for label, make in cases:
            with self.subTest(label=label):
                make()
                with self.assertRaises(ValueError):
                    runner.test_files(self.tests)
                for name in ('test_b.py', 'linked'):
                    path = self.tests / name
                    if path.is_symlink() or path.exists():
                        path.unlink()
        # Positive control: the one real file still inventories alone.
        self.assertEqual([p.name for p in runner.test_files(self.tests)],
                         ['test_a.py'])

    def test_case_respelling_does_not_create_a_second_test_identity(self):
        target = self.write('test_a.py')
        alias = self.tests / 'Test_a.py'
        # On a case-insensitive volume, writing or unlinking the alias
        # would overwrite or remove the original fixture.
        if alias.exists():
            self.assertTrue(alias.samefile(target))
            files = runner.test_files(self.tests)
            self.assertEqual(files, [target])
            with self.assertRaisesRegex(ValueError, 'not in the test inventory'):
                runner.select_files(files, only=[alias.name])
        else:
            self.write(alias.name)
            with self.assertRaisesRegex(ValueError, 'respells'):
                runner.test_files(self.tests)

    def test_selection_is_one_exact_shard_and_name_list(self):
        files = [self.write(f'test_{index}.py') for index in range(5)]
        # Positive controls: shards partition, path spellings and the empty
        # --only selection keep their established meaning.
        parts = [runner.select_files(files, shard=(index, 3))
                 for index in (1, 2, 3)]
        self.assertEqual(sorted(p.name for part in parts for p in part),
                         [p.name for p in files])
        self.assertEqual(
            [p.name for p in runner.select_files(
                files, only=['tests/test_1.py', 'test_1.py'])],
            ['test_1.py'])
        self.assertEqual(runner.select_files(files, only=[]), [])
        self.assertEqual(runner.parse_shard('2/3'), (2, 3))
        for shard in [(0, 3), (4, 3), (5, 2), (True, True), (1.0, 2),
                      '1/2', (1,), (1, 2, 3)]:
            with self.subTest(shard=shard):
                with self.assertRaises(ValueError):
                    runner.select_files(files, shard=shard)
        for only in ['test_1.py', [3], [b'test_1.py'], [''], [None]]:
            with self.subTest(only=only):
                with self.assertRaises(ValueError):
                    runner.select_files(files, only=only)
        # PathLike --only entries are accepted, so an unknown one must
        # raise the same ValueError as an unknown string, not TypeError
        # from joining/sorting raw Path objects.
        self.assertEqual(
            [p.name for p in runner.select_files(files, only=[Path('test_2.py')])],
            ['test_2.py'])
        with self.assertRaisesRegex(ValueError, 'not in the test inventory'):
            runner.select_files(files, only=[Path('test_missing.py'), 'test_also_missing.py'])
        for text in ['01/02', '١/٢', '+1/2', '1/2 ', '1/' + '9' * 30, '0/3']:
            with self.subTest(text=text):
                with self.assertRaises(argparse.ArgumentTypeError):
                    runner.parse_shard(text)

    def test_routing_reads_the_whole_module_namespace(self):
        pytest_route = ['-m', 'pytest', '-q']
        cases = [
            ('test_nested_if.py',
             "if True:\n    def test_x(): assert False\n", pytest_route),
            ('test_nested_try.py',
             "try:\n    class TestX:\n        def test_x(self): assert False\n"
             "except Exception:\n    pass\n", pytest_route),
            ('test_nested_with.py',
             "from contextlib import nullcontext\nwith nullcontext():\n"
             "    def test_x(): assert False\n", pytest_route),
            ('test_loop_else.py',
             "for x in ():\n    pass\nelse:\n"
             "    def test_x(): assert False\n", pytest_route),
            ('test_imported.py', "from helpers import test_x\n", pytest_route),
            ('test_assigned.py', "test_x = lambda: None\n", pytest_route),
            ('test_assigned_class.py',
             "class Checks:\n    def test_x(self): assert False\n"
             "TestChecks = Checks\n", pytest_route),
            ('test_fake_base.py',
             "class Fake:\n    class TestCase: pass\n"
             "class T(Fake.TestCase):\n"
             "    def test_x(self): assert False\n",
             ['-m', 'pytest', '-q', '-o', 'python_classes=*']),
            ('test_latin1.py',
             b"# -*- coding: latin-1 -*-\n# caf\xe9\n"
             b"def test_x(): assert False\n", pytest_route),
        ]
        for name, source, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(self.route(name, source)[1:1 + len(expected)],
                                 expected)

    def test_routing_keeps_real_unittest_and_script_identities(self):
        discover = ['-m', 'unittest', 'discover']
        cases = [
            ('test_alias.py',
             "import unittest as ut\nclass T(ut.TestCase):\n"
             "    def test_x(self): pass\n", discover),
            ('test_from_import.py',
             "from unittest import TestCase as TC\nclass T(TC):\n"
             "    def test_x(self): pass\n", discover),
            ('test_case_module.py',
             "from unittest import case\nclass T(case.TestCase):\n"
             "    def test_x(self): pass\n", discover),
            ('test_type_checking.py',
             "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n"
             "    def test_x(): assert False\n" + UNIT, discover),
            ('test_data_only.py', "test_data = {'a': 1}\nprint('setup')\n",
             discover),
            ('test_with_setup.py',
             "with open(__file__, 'rb') as f:\n    data = f.read()\n" + UNIT,
             discover),
        ]
        for name, source, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(self.route(name, source)[1:4], expected)
        script_cases = [
            ('test_main_in.py',
             "if __name__ in ('__main__',):\n    raise SystemExit(0)\n"),
            ('test_conditional_main.py',
             "import sys\nif sys.version_info >= (3,):\n"
             "    if __name__ == '__main__':\n        raise SystemExit(0)\n"),
            ('test_main_def.py',
             "if __name__ == '__main__':\n"
             "    def test_x(): assert False\n    test_x()\n"),
        ]
        for name, source in script_cases:
            with self.subTest(name=name):
                command = self.route(name, source)
                self.assertEqual(command, [sys.executable,
                                           str(self.tests / name)])

    def test_command_refuses_other_trees_and_bad_interpreters(self):
        path = self.write('test_a.py')
        elsewhere = self.folder / 'elsewhere'
        elsewhere.mkdir()
        (elsewhere / 'test_a.py').write_text("def test_else(): assert False\n")
        for python, candidate in [
                ([sys.executable], elsewhere / 'test_a.py'),
                ([sys.executable], self.tests / 'test_missing.py'),
                ('python', path), ([], path), ([sys.executable, ''], path),
                ]:
            with self.subTest(python=python, candidate=str(candidate)):
                with self.assertRaises(ValueError):
                    runner.test_command(python, self.tests, candidate)
        # Positive control: the inventory spelling itself still routes.
        self.assertEqual(
            runner.test_command([sys.executable], self.tests, path)[1:4],
            ['-m', 'unittest', 'discover'])

    @unittest.skipUnless(os.name == 'posix', 'POSIX file modes')
    def test_unreadable_file_fails_without_abandoning_the_inventory(self):
        blocked = self.write('test_a.py',
                             "if __name__ == '__main__':\n    print('a ran')\n")
        self.write('test_b.py',
                   "if __name__ == '__main__':\n    print('b ran')\n")
        blocked.chmod(0)
        self.addCleanup(blocked.chmod, 0o600)
        if os.access(blocked, os.R_OK):
            self.skipTest('file remains readable despite mode 0')
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = runner.run(self.tests)
        self.assertEqual(result, 1)
        self.assertIn('2 files attempted; 1 failed', stderr.getvalue())
        self.assertIn('FAILED FILE: test_a.py', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
