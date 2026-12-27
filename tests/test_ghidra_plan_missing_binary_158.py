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
m = load('ghidra_plan')
def plan(binary_exists):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        launcher = root/'ghidra'/'support'/'analyzeHeadless'
        launcher.parent.mkdir(parents=True); launcher.write_text('')
        binary = root/'hl-node'
        if binary_exists: binary.write_bytes(b'\x7fELF')
        return m.render_import_plan(root/'ghidra', root/'proj', 'hl-node-115',
                                    binary, root/'log', windows=False)
class T(unittest.TestCase):
    def test_missing_binary_is_refused(self):
        with self.assertRaises(ValueError):
            plan(False)
    def test_existing_binary_still_plans(self):
        self.assertIn('-import', plan(True))
if __name__ == '__main__': unittest.main()
