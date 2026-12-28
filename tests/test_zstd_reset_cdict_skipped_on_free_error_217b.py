import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m = load('zstd_compress_cache_115')
import unittest

class T(unittest.TestCase):
    def test_bad(self):
        cdict = m.CDict()
        ctx = {0xE48: 0x1234, 0xE68: cdict}
        calls = []
        def boom(ptr):
            calls.append(ptr)
            raise RuntimeError('free failed')
        with self.assertRaises(RuntimeError):
            m.reset_cctx(ctx, free=boom)
        self.assertTrue(cdict.freed)
        self.assertEqual(ctx[0xE48], 0)
        self.assertEqual(ctx[0xE68], 0)
        # Retry must not double-free the workspace.
        self.assertEqual(m.reset_cctx(ctx, free=boom), [])
        self.assertEqual(calls, [0x1234])
    def test_ok(self):
        cdict = m.CDict()
        ctx = {0xE48: 0x1234, 0xE68: cdict}
        freed = []
        out = m.reset_cctx(ctx, free=freed.append)
        self.assertEqual(freed, [0x1234])
        self.assertEqual(out, [0x1234, cdict])
        self.assertTrue(cdict.freed)
        self.assertEqual(ctx[0xE48], 0)
        self.assertEqual(ctx[0xE68], 0)
