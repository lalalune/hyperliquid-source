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

import json, tempfile, unittest
m = load('census_evidence')
DIGEST = 'a'*64
REGISTRY = {'windows': [{'id': 'wave1-window', 'start': 16, 'end': 32,
                         'target_body_sha256': DIGEST}]}
def tree(linked):
    tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name)/'repo'
    wave = root/'research'/'work-items'/'x-relocations-wave'
    wave.mkdir(parents=True)
    doc = json.dumps({'records': [{'id': 'wave1-window', 'start': 16, 'end': 32,
                                    'target_body_sha256': DIGEST}]})
    if linked:
        outside = Path(tmp.name)/'outside.json'; outside.write_text(doc)
        (wave/'comparison.json').symlink_to(outside)
    else:
        (wave/'comparison.json').write_text(doc)
    return tmp, root
class T(unittest.TestCase):
    def test_symlinked_comparison_outside_root_refused(self):
        tmp, root = tree(True)
        with tmp, self.assertRaises(ValueError):
            m.own_placements(root, REGISTRY, 'wave1-')
    def test_comparison_inside_root_still_counts(self):
        tmp, root = tree(False)
        with tmp:
            self.assertEqual(len(m.own_placements(root, REGISTRY, 'wave1-')), 1)
if __name__ == '__main__': unittest.main()
