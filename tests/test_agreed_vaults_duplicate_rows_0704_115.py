"""agreed-vaults-moves.tsv: duplicate rows must be refused, not collapsed by the start_va dict."""
import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-function-owners'
HEADER = 'start_va\twindow_id\told_component\told_dependency\tnew_component\tnew_dependency\told_label\tbytes\trule\tstrength\tevidence'


def load(td, rows):
    td = Path(td)
    shutil.copy(PACKET / 'agreed_vaults_moves.py', td / 'agreed_vaults_moves.py')
    (td / 'agreed-vaults-moves.tsv').write_text(HEADER + '\n' + '\n'.join(rows) + '\n')
    equiv = types.ModuleType('equiv')

    def image():
        raise RuntimeError('reached the binary')

    equiv.Image = image
    sys.modules['equiv'] = equiv
    spec = importlib.util.spec_from_file_location('agreed_vaults_moves_0704', td / 'agreed_vaults_moves.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rows(n=25):
    return ['0x%x\tw%d\taction-wire\t\tvaults\t\t\t10\tR1\tstrong\tevidence' % (0x1000 + 16 * i, i) for i in range(n)]


class DuplicateRows(unittest.TestCase):
    def test_a_duplicated_row_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            mod = load(td, rows() + [rows()[0]])
            with self.assertRaises(SystemExit):
                mod.check()

    def test_a_duplicated_window_id_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            dup = rows()
            dup[1] = dup[1].replace('\tw1\t', '\tw0\t')
            mod = load(td, dup)
            with self.assertRaises(SystemExit):
                mod.check()

    def test_twenty_five_distinct_rows_reach_the_binary(self):
        with tempfile.TemporaryDirectory() as td:
            mod = load(td, rows())
            with self.assertRaises(RuntimeError):
                mod.check()


if __name__ == '__main__':
    unittest.main()
