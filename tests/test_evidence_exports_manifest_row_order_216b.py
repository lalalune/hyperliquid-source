import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import hashlib, tempfile
from pathlib import Path
m = load('evidence_exports')
class T(unittest.TestCase):
    def _export(self, root, order, contents):
        root.mkdir(parents=True)
        lines = []
        for name in order:
            data = contents[name]
            (root / name).write_bytes(data)
            lines.append(hashlib.sha256(data).hexdigest() + '  ' + name)
        manifest = root / 'MANIFEST.sha256'
        manifest.write_text('\n'.join(lines) + '\n')
        return m.comparable_export(manifest)
    def test_bad(self):
        contents = {'a.txt': b'alpha', 'b.txt': b'beta'}
        with tempfile.TemporaryDirectory() as td:
            first = self._export(Path(td) / 'one', ['a.txt', 'b.txt'], contents)
            second = self._export(Path(td) / 'two', ['b.txt', 'a.txt'], contents)
        self.assertEqual(first, second)
    def test_ok(self):
        with tempfile.TemporaryDirectory() as td:
            first = self._export(Path(td) / 'one', ['a.txt'], {'a.txt': b'alpha'})
            second = self._export(Path(td) / 'two', ['a.txt'], {'a.txt': b'gamma'})
        self.assertNotEqual(first, second)
