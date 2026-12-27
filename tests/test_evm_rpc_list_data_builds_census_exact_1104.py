"""Regression: evm-rpc-list-data capture must refuse duplicate builds.txt tags."""
import importlib.machinery, importlib.util, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3922-evm-rpc-list-data-1226"
captured = []
rerun = types.SimpleNamespace(
    compare=types.SimpleNamespace(Target=lambda node: types.SimpleNamespace(index={})),
    scan=types.SimpleNamespace(Node=lambda: object()),
    capture=lambda tag, folders, target: captured.append(tag) or "ok")
old = (importlib.util.spec_from_file_location, importlib.util.module_from_spec)
loader = importlib.machinery.SourceFileLoader("evm_rpc_list_capture_mod", str(PACKET / "capture.py"))
mod = types.ModuleType(loader.name); mod.__file__ = str(PACKET / "capture.py")
loader.exec_module(mod)
class CensusExact(unittest.TestCase):
    def test_duplicate_tag_refused(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "builds.txt").write_text("a erl-one\nb erl-one\n")
            old_here = mod.HERE; mod.HERE = here
            importlib.util.spec_from_file_location = lambda *a, **k: types.SimpleNamespace(
                loader=types.SimpleNamespace(exec_module=lambda m: None))
            importlib.util.module_from_spec = lambda spec: rerun
            try:
                with self.assertRaises(SystemExit):
                    mod.main(t)
            finally:
                mod.HERE = old_here
                importlib.util.spec_from_file_location, importlib.util.module_from_spec = old
if __name__ == "__main__":
    unittest.main()
