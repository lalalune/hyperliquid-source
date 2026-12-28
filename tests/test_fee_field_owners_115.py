"""Owners of the eleven FeeTracker and Clearinghouse field serializers (#3913)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-004-node115-fee-field-owners'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_check():
    spec = importlib.util.spec_from_file_location('fee_field_owners_check', HERE / 'check.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeeFieldOwnersTest(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run([sys.executable, '-B', str(HERE / 'check.py')], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('owners supported: 11', proc.stdout)

    def test_changed_facts_are_rejected(self):
        check = load_check()
        good = json.loads((HERE / 'records.json').read_text())
        check.validate(good)
        for change in (
                lambda r: r['windows'][1]['direct_callers'].append('0x1419300'),
                lambda r: r['windows'][1].update(address_taken_by_relocation=True),
                lambda r: r['windows'][5].update(own_keys=['collected_builder_fees']),
                lambda r: r['windows'][5].update(parent_keys={'0x27502f0': []}),
                lambda r: r['decoders']['fees'].update(struct_text_slot=None)):
            bad = copy.deepcopy(good)
            change(bad)
            with self.assertRaises(ValueError):
                check.validate(bad)

    def test_registry_uses_these_owners(self):
        rows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows']
                if w['target'] == 'node115'}
        for rec in json.loads((HERE / 'records.json').read_text())['windows']:
            window = rows[int(rec['start'], 16)]
            self.assertEqual(window['end'] - window['start'], rec['bytes'])
            self.assertEqual(window['component'], rec['owner'])
        self.assertEqual(rows[0x36e1b90].get('dependency'), 'rust-core')

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fee-field-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'check.py', 'offline.log', 'records.json'])
        for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
            want, name = line.split('  ')
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), want, name)


if __name__ == '__main__':
    unittest.main()
