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

import unittest
m = load('mcp_stdio')
class T(unittest.TestCase):
    def test_frame_without_jsonrpc_is_refused(self):
        with self.assertRaises(RuntimeError):
            m._parse_frame(b'{"id": 1, "result": 42}')
    def test_jsonrpc_frame_still_parses(self):
        self.assertEqual(m._parse_frame(b'{"jsonrpc": "2.0", "id": 1, "result": 42}')['result'], 42)
if __name__ == '__main__': unittest.main()
