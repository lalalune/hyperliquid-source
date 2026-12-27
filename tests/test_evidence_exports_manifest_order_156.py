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

import hashlib, tempfile, unittest
m = load('evidence_exports')
def export(order):
    tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name); rows = []
    for name in ('a.txt', 'b.txt'):
        data = (name + ' bytes').encode()
        (root / name).write_bytes(data)
        rows.append(hashlib.sha256(data).hexdigest() + '  ' + name)
    manifest = root / 'MANIFEST.sha256'
    manifest.write_text('\n'.join(rows[i] for i in order) + '\n')
    return tmp, manifest
class T(unittest.TestCase):
    def test_reordered_manifest_compares_equal(self):
        tmp_a, a = export((0, 1)); tmp_b, b = export((1, 0))
        with tmp_a, tmp_b:
            self.assertEqual(m.comparable_export(a), m.comparable_export(b))
    def test_same_order_manifest_still_compares_equal(self):
        tmp_a, a = export((0, 1)); tmp_b, b = export((0, 1))
        with tmp_a, tmp_b:
            self.assertEqual(m.comparable_export(a), m.comparable_export(b))
if __name__ == '__main__': unittest.main()
