import importlib, importlib.util, os, sys, unittest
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
d = load('doctor')
class T(unittest.TestCase):
    def test_nightly_suffix_rejected(self):
        self.assertFalse(d._identified('rust-1.94.1', 'rustc 1.94.1-nightly (abc123 2026-01-01)'))
        self.assertFalse(d._identified('rust-1.94.1', 'rustc 1.94.1-beta.1 (abc123 2026-01-01)'))
    def test_exact_pinned_rustc_accepted(self):
        self.assertTrue(d._identified('rust-1.94.1', 'rustc 1.94.1 (abc123 2026-01-01)'))
        self.assertTrue(d._identified('rust-1.94.1', 'rustc 1.94.1'))
        self.assertFalse(d._identified('rust-1.94.1', 'rustc 1.94.10 (abc123 2026-01-01)'))
if __name__ == '__main__': unittest.main()
