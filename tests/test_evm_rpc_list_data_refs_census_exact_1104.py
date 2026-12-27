"""Regression: evm-rpc-list-data register must refuse a truncated refs census."""
import importlib.machinery, importlib.util, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3922-evm-rpc-list-data-1226"
rules = types.SimpleNamespace(scan=types.SimpleNamespace(
    load=lambda: {"refs": [0, 0, 0x5000, 0, 0, 1], "funcs": [(0x1000,)]}))
old = (importlib.util.spec_from_file_location, importlib.util.module_from_spec)
importlib.util.spec_from_file_location = lambda *a, **k: types.SimpleNamespace(
    loader=types.SimpleNamespace(exec_module=lambda m: None))
importlib.util.module_from_spec = lambda spec: rules
try:
    loader = importlib.machinery.SourceFileLoader("evm_rpc_list_register_mod", str(PACKET / "register.py"))
    mod = types.ModuleType(loader.name); mod.__file__ = str(PACKET / "register.py")
    loader.exec_module(mod)
finally:
    importlib.util.spec_from_file_location, importlib.util.module_from_spec = old
class CensusExact(unittest.TestCase):
    def test_truncated_refs_refused(self):
        node = types.SimpleNamespace(by={".got": {"address": 0x9000, "size": 0x100}})
        with self.assertRaises(ValueError):
            mod.reads(node, {}, {0x1000})
if __name__ == "__main__":
    unittest.main()
