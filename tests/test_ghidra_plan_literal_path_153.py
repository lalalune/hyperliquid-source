import importlib, importlib.util, os, sys, tempfile, types, unittest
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
sys.modules.setdefault('artifacts', types.SimpleNamespace(
    ROOT=Path('.'), check=lambda *a: None, manifest_item=lambda *a: {}))
sys.modules.setdefault('doctor', types.SimpleNamespace(locate_ghidra=lambda: None))
g = load('ghidra_plan')
class T(unittest.TestCase):
    def plan(self, windows, project_dir):
        with tempfile.TemporaryDirectory() as tmp:
            support = Path(tmp) / 'support'; support.mkdir()
            (support / ('analyzeHeadless.bat' if windows else 'analyzeHeadless')).touch()
            return g.render_import_plan(Path(tmp), project_dir, 'hl-115-abc',
                                        'C:\\bin\\hl-node', 'C:\\work\\x.log',
                                        windows=windows)
    def test_bracketed_project_dir_created_literally(self):
        # PowerShell -Path expands [1] as a wildcard character class, so the
        # plan would create (or fail on) a different directory than named.
        plan = self.plan(True, 'C:\\work\\proj[1]')
        self.assertIn("-LiteralPath 'C:\\work\\proj[1]'", plan)
    def test_plain_windows_and_posix_plans_still_render(self):
        self.assertIn('analyzeHeadless.bat', self.plan(True, 'C:\\work\\proj'))
        self.assertIn('mkdir -p', self.plan(False, '/work/proj'))
if __name__ == '__main__': unittest.main()
