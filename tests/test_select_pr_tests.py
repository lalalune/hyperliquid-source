import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import select_pr_tests


def tree(root, files):
    for relative, text in files.items():
        path = Path(root, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')


class SelectPrTests(unittest.TestCase):
    def test_transitive_helper_and_tool_chains_are_selected(self):
        # The chains in this repo: tests reach byte_progress through
        # tests/info_api_drop_checks.py, and rea through artifacts.
        with tempfile.TemporaryDirectory() as tmp:
            tree(tmp, {
                'tools/byte_progress.py': '',
                'tools/artifacts.py': '',
                'tools/rea.py': 'from artifacts import check\n',
                'tests/info_api_drop_checks.py':
                    'from byte_progress import load_registry\n',
                'tests/test_via_helper.py':
                    'import info_api_drop_checks\n',
                'tests/test_via_tool.py': 'import rea\n',
                'tests/test_direct.py': 'import byte_progress\n',
                'tests/test_unrelated.py': 'import json\n',
            })
            self.assertEqual(
                select_pr_tests.select(tmp, ['tools/byte_progress.py']),
                ['tests/test_direct.py', 'tests/test_via_helper.py'])
            self.assertEqual(
                select_pr_tests.select(tmp, ['tools/artifacts.py']),
                ['tests/test_via_tool.py'])

    def test_changed_and_deleted_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree(tmp, {
                'tools/gone.py': '',
                'tests/test_changed.py': 'import json\n',
                'tests/test_importer.py': 'import gone\n',
            })
            Path(tmp, 'tools/gone.py').unlink()
            self.assertEqual(
                select_pr_tests.select(
                    tmp, ['tools/gone.py', 'tests/test_changed.py',
                          'tests/test_deleted.py', 'README.md']),
                ['tests/test_changed.py', 'tests/test_importer.py'])

    def test_py_spelling_and_helper_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree(tmp, {
                'tools/runner.py': "TARGET = 'tools/inv.py'\n",
                'tests/helper.py': '',
                'tests/test_runner.py': 'import runner\n',
                'tests/test_helper.py': 'from helper import thing\n',
            })
            self.assertEqual(
                select_pr_tests.select(tmp, ['tools/inv.py']),
                ['tests/test_runner.py'])
            self.assertEqual(
                select_pr_tests.select(tmp, ['tests/helper.py']),
                ['tests/test_helper.py'])


if __name__ == '__main__':
    unittest.main()
