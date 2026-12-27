import hashlib, sys, tempfile, unittest
from pathlib import Path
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
e = load('evidence_exports')
def export(root, order):
    root.mkdir(parents=True)
    rows=[]
    for name in order:
        body = (name+' body\n').encode(); (root/name).write_bytes(body)
        rows.append(hashlib.sha256(body).hexdigest()+'  '+name)
    (root/'MANIFEST.sha256').write_text('\n'.join(rows)+'\n')
    return e.comparable_export(root/'MANIFEST.sha256')
class T(unittest.TestCase):
    def test_manifest_row_order_is_not_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            a = export(Path(td)/'one', ['a.txt','b.txt'])
            b = export(Path(td)/'two', ['b.txt','a.txt'])
            self.assertEqual(a, b)
    def test_different_files_still_differ(self):
        with tempfile.TemporaryDirectory() as td:
            a = export(Path(td)/'one', ['a.txt'])
            b = export(Path(td)/'two', ['b.txt'])
            self.assertNotEqual(a, b)
if __name__=='__main__': unittest.main()
