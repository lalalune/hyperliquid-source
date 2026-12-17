import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-002-i3929-native-source-licenses'
spec = importlib.util.spec_from_file_location('native_audit_3929', HERE / 'native_audit.py')
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class NativeSourceLicenses(unittest.TestCase):
    def test_tree_matches_recorded_classification(self):
        doc = native.audit()
        native.check(doc)
        self.assertEqual(doc, json.loads((HERE / 'native.json').read_text()))
        self.assertFalse([e for e in doc['exceptions'] if e['state'] == 'compiled'])

    def test_changes_are_rejected(self):
        source = next(p for p in json.loads((HERE / 'compiled.json').read_text())['compiled']['rocksdb-checkpoint']
                      if p.endswith('/lz4.c'))
        notice = next(p for p in native.tracked() if p.endswith('/jemalloc/COPYING'))
        read = lambda p: (ROOT / p).read_bytes()
        gpl = native.audit(lambda p: b'/* GNU General Public License */' if p == source else read(p))
        with self.assertRaises(ValueError):
            native.check(gpl)
        changed = native.audit(lambda p: read(p) + b'x' if p == notice else read(p))
        self.assertNotEqual(changed['licence_files_of_compiled_sources'],
                            json.loads((HERE / 'native.json').read_text())['licence_files_of_compiled_sources'])
        self.assertIn('NO LICENCE FILE', native.classify('int x;', []))
        self.assertEqual(native.classify('GNU General Public License or Apache License', ['x']), 'GPL + Apache-2.0')


if __name__ == '__main__':
    unittest.main()
