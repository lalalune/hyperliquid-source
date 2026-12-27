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
m = load('doctor')
def version(text):
    with tempfile.TemporaryDirectory() as tmp:
        props = Path(tmp)/'Ghidra'/'application.properties'
        props.parent.mkdir(parents=True); props.write_text(text)
        return m._ghidra_version(Path(tmp))
class T(unittest.TestCase):
    def test_bare_key_overrides_earlier_version(self):
        self.assertIsNone(version(
            'application.version=11.3.2\napplication.version\n'))
    def test_plain_version_still_reads(self):
        self.assertEqual(version('application.version=11.3.2\n'), '11.3.2')
if __name__ == '__main__': unittest.main()
