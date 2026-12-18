import importlib.util
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-built-gate-recheck'
SPEC = importlib.util.spec_from_file_location('built_gate_recheck_115', PACKET / 'recheck.py')
recheck = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recheck)


class BuiltGateRecheck115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = recheck.load()
        cls.readme = (PACKET / 'README.md').read_text()
        cls.tree = recheck.crates()

    def test_records_match_readme_and_tree(self):
        total, failing, _ = recheck.check(self.rows, self.readme, self.tree)
        self.assertEqual((total, failing), (375, 0))
        self.assertEqual(sum(row[4] for row in self.rows), 4905)
        self.assertEqual(sum(row[5] for row in self.rows), 0)

    def test_every_recorded_failure_needs_registry_packages(self):
        for _, crate, registry, result, _, _ in self.rows:
            self.assertEqual(result != 'pass', registry > 0, crate)

    def test_direct_probes_are_separate_from_locked_snapshot(self):
        direct = {(name, path) for name, path, locks in self.tree if not locks}
        self.assertEqual(direct, {('risk', p) for p in recheck.DIRECT_RUSTC})
        recorded = {path for _, path, *_ in self.rows}
        self.assertFalse(recorded.intersection(recheck.DIRECT_RUSTC))
        for path, (provider, _, _) in recheck.DIRECT_RUSTC.items():
            self.assertIn(provider, recorded)
            self.assertEqual(recheck.registry_packages(provider), 0)
            with self.assertRaisesRegex(ValueError, 'no tracked lock'):
                recheck.check(self.rows, self.readme, [('foundation', path, [])])
            with self.assertRaisesRegex(ValueError, 'no tracked lock'):
                recheck.check(self.rows, self.readme, [('risk', provider, [])])

    def test_direct_probe_inputs_are_required(self):
        for path, (provider, _, _) in recheck.DIRECT_RUSTC.items():
            for rel in (path + '/main.rs', provider + '/Cargo.lock'):
                original = recheck.digest

                def changed(file):
                    return '0' * 64 if file == ROOT / rel else original(file)

                with self.subTest(rel=rel), mock.patch.object(recheck, 'digest', changed):
                    with self.assertRaisesRegex(ValueError, 'Direct rustc input changed'):
                        recheck.check_direct_rustc(path)
            with mock.patch.object(recheck.subprocess, 'check_output', return_value=''):
                with self.assertRaisesRegex(ValueError, 'input set changed'):
                    recheck.check_direct_rustc(path)

    def test_changed_records_are_rejected(self):
        self.assertEqual(recheck.controls(self.rows, self.readme, self.tree), 3)


if __name__ == '__main__':
    unittest.main()
