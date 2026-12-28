import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('zstd_stream_destructors115')
class FakeLib:
    def __init__(self): self.creates = 0
    def ZSTD_createCCtx(self): self.creates += 1; return 0x1234
    def ZSTD_createDCtx(self): self.creates += 1; return 0x5678
class T(unittest.TestCase):
    def setUp(self): self.fake = FakeLib(); m._lib = self.fake
    def tearDown(self): m._lib = None
    def test_bad(self):
        for create in ('create_ccctx', 'create_dctx'):
            reg = m.CtxRegistry(); del reg._live
            with self.assertRaises(ValueError):
                getattr(reg, create)()
        self.assertEqual(self.fake.creates, 0)
    def test_ok(self):
        reg = m.CtxRegistry()
        self.assertEqual(reg.create_ccctx(), 0x1234)
        self.assertEqual(reg.live_count(), 1)
