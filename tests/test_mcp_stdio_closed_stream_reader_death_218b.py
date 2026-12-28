import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('mcp_stdio')
class Closed:
    def readline(self):
        raise ValueError('I/O operation on closed file.')
class Good:
    def __init__(self): self.rows = [b'{"jsonrpc":"2.0","id":1,"result":42}\n', b'']
    def readline(self): return self.rows.pop(0)
class T(unittest.TestCase):
    def test_closed_stream_reports_read_failure(self):
        reader = m.JsonLineReader(Closed())
        with self.assertRaises(RuntimeError) as cm:
            reader.receive(1, timeout=1)
        self.assertIn('pipe read failed', str(cm.exception))
    def test_ok(self):
        self.assertEqual(m.JsonLineReader(Good()).receive(1, timeout=2), 42)
