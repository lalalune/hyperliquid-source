import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

import unittest
m = load('build_provenance')
FACT = {'key': 'comment', 'label': 'exact', 'value': 'GCC: stamp',
        'evidence': {'file_offset': '0x10'}}
class T(unittest.TestCase):
    def test_dropped_duplicate_fact_is_a_diff(self):
        removed, added = m.diff({'facts': [FACT, dict(FACT)]}, {'facts': [FACT]})
        self.assertEqual(len(removed), 1)
        self.assertEqual(added, [])
    def test_same_multiplicity_still_diffs_empty(self):
        self.assertEqual(m.diff({'facts': [FACT, dict(FACT)]},
                                {'facts': [dict(FACT), FACT]}), ([], []))
if __name__ == '__main__': unittest.main()
