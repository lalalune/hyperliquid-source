"""evidence-exports: regression test (seri236)."""
import ast, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/evidence_exports.py'
STUB = """
from pathlib import Path
class _Meta(type):
    def __getattr__(cls, name): return _Dummy
    def __truediv__(cls, other): return Path('/nonexistent-stub') / str(other)
    def __rtruediv__(cls, other): return Path('/nonexistent-stub')
    def __add__(cls, other): return 0x100000
    def __radd__(cls, other): return 0x100000
    def __sub__(cls, other): return 0x100000
    def __mul__(cls, other): return 0x100000
class _Dummy(metaclass=_Meta):
    def __init__(self, *a, **k): pass
    def __call__(self, *a, **k): return _Dummy()
    def __getattr__(self, name): return _Dummy
    def __truediv__(self, other): return Path('/nonexistent-stub') / str(other)
    def __getitem__(self, k): return _Dummy()
    def __iter__(self): return iter(())
    def __bool__(self): return True
def __getattr__(name): return _Dummy
"""
def _run(argv):
    # Run a copy of the tool with stub sibling modules, so the CLI
    # parsing under test is exercised without the #115 packet/binary.
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        tree = ast.parse(TARGET.read_text(encoding='utf-8'))
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names: mods.add(a.name.split('.')[0])
            elif isinstance(n, ast.ImportFrom) and n.module:
                mods.add(n.module.split('.')[0])
        for m in mods - set(sys.stdlib_module_names):
            (td / (m + '.py')).write_text(STUB)
        script = td / TARGET.name
        shutil.copyfile(TARGET, script)
        env = dict(os.environ, PYTHONPATH=str(td))
        return subprocess.run([sys.executable, str(script), *argv],
                              capture_output=True, text=True, cwd=td,
                              env=env, timeout=60)
class RegressionTests(unittest.TestCase):
    def test_manifest_line_separator(self):
        import hashlib, importlib.util, types
        stub = types.ModuleType('artifacts')
        stub.canonical_manifest_path = lambda name: name
        stub.manifest_path_key = lambda name: name
        sys.modules['artifacts'] = stub
        spec = importlib.util.spec_from_file_location('evidence_exports', TARGET)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td); (td / 'a.txt').write_bytes(b'x')
            digest = hashlib.sha256(b'x').hexdigest()
            manifest = td / 'MANIFEST.sha256'
            manifest.write_text(digest + '  a.txt\n')
            self.assertIn(b'a.txt', mod.comparable_export(manifest))
            # A vertical-tab respelling is not the LF manifest.
            manifest.write_bytes((digest + '  a.txt\x0b').encode())
            with self.assertRaises(ValueError):
                mod.comparable_export(manifest)
if __name__ == '__main__':
    unittest.main()
