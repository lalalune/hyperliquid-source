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

import tempfile, unittest
m = load('artifacts')
ITEM = {'sha256': 'a'*64, 'size': 123}
def pointer(extra):
    tmp = tempfile.TemporaryDirectory(); p = Path(tmp.name)/'blob'
    p.write_text('version https://git-lfs.github.com/spec/v1\n'
                 + 'oid sha256:' + 'a'*64 + '\nsize 123\n' + extra)
    return tmp, p
class T(unittest.TestCase):
    def test_conflicting_second_oid_is_not_this_pointer(self):
        tmp, p = pointer('oid sha256:' + 'b'*64 + '\n')
        with tmp:
            self.assertFalse(m.is_lfs_pointer(p, ITEM))
    def test_exact_pointer_still_recognised(self):
        tmp, p = pointer('')
        with tmp:
            self.assertTrue(m.is_lfs_pointer(p, ITEM))
if __name__ == '__main__': unittest.main()
