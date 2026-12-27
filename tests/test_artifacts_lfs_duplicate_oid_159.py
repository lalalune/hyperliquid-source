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

import tempfile
m = load('artifacts')
class T(unittest.TestCase):
    def _pointer(self, tmp, extra):
        path = Path(tmp) / 'blob'
        path.write_text('version https://git-lfs.github.com/spec/v1\noid sha256:' + 'a' * 64 + '\n' + extra + 'size 123\n')
        return path
    def test_conflicting_second_oid_is_not_the_pointer(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._pointer(tmp, 'oid sha256:' + 'b' * 64 + '\n')
            self.assertFalse(m.is_lfs_pointer(path, {'sha256': 'a' * 64, 'size': 123}))
    def test_single_oid_pointer_still_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._pointer(tmp, '')
            self.assertTrue(m.is_lfs_pointer(path, {'sha256': 'a' * 64, 'size': 123}))
if __name__ == '__main__': unittest.main()
