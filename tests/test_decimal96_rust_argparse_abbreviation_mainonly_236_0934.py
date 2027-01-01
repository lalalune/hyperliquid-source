"""decimal96-rust: regression test (seri236)."""
import ast, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/decimal96_rust.py'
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
    def _parser(self):
        # Extract just the parser construction from the tool source, so
        # the CLI spelling rule is exercised without the packet/binary.
        import argparse, copy
        from types import SimpleNamespace
        tree = ast.parse(TARGET.read_text(encoding='utf-8'))
        nodes, var = [], None
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and 'ArgumentParser' in ast.unparse(n.value.func):
                nodes.append((n.lineno, copy.deepcopy(n))); var = n.targets[0].id
            elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and n.value.func.attr == 'add_argument':
                nodes.append((n.lineno, copy.deepcopy(n)))
        ns = {'argparse': argparse, 'Path': Path, '__doc__': 'tool',
              'ROOT': Path('.'), 'TARGET': Path('.'),
              'leaf': SimpleNamespace(TARGET=Path('.'))}
        for _, node in sorted(nodes, key=lambda t: t[0]):
            for sub in ast.walk(node):
                if isinstance(sub, ast.keyword) and sub.arg == 'default':
                    sub.value = ast.Constant(value=None)
            exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])), '<parser>', 'exec'), ns)
        return ns[var]
    def test_well_formed_help(self):
        with self.assertRaises(SystemExit) as cm:
            self._parser().parse_args(['--help'])
        self.assertEqual(cm.exception.code, 0)
    def test_abbreviated_flag_rejected(self):
        # --binar is not a spelled flag; argparse abbreviation must not
        # read it as --binary.
        with self.assertRaises(SystemExit) as cm:
            self._parser().parse_args(['--binar', 'x', '--rustc', 'x', '--linker', 'x', '--output', 'x'])
        self.assertEqual(cm.exception.code, 2)
if __name__ == '__main__':
    unittest.main()
