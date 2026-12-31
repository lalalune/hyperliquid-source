import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents','foundation_millis','byte_progress'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections=lambda *a: []
sys.modules['fde_extents'].fde_extents=lambda *a:(None,[],None)
sys.modules['foundation_millis'].decode_export=lambda *a:{}
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); sys.modules.setdefault('artifacts',_a)
def load(name):
    root=Path(__file__).resolve().parents[1]
    for cand in (root/'tools', root/'green'/'tools', root/'orig'/'tools'):
        if (cand/(name+'.py')).is_file(): sys.path.insert(0,str(cand)); break
    override=os.environ.get('MODULE_PATH')
    if override:
        spec=importlib.util.spec_from_file_location(name,override); mod=importlib.util.module_from_spec(spec); sys.modules[name]=mod; spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
import tempfile
m=load('shard_byte_windows')
class T(unittest.TestCase):
    def _run(self, registry):
        tmp=tempfile.TemporaryDirectory(); root=Path(tmp.name)
        (root/'research').mkdir()
        m.byte_progress.load_registry=lambda r,rel: registry
        return tmp, root
    def test_oversize_index_refused_unwritten(self):
        tmp,root=self._run({'schema_version':1,'note':'x'*(1024*1024),'windows':[]})
        with self.assertRaises(ValueError):
            m.shard_registry(root)
        self.assertFalse((root/'research/byte-windows.json').exists())
        tmp.cleanup()
    def test_small_registry_still_shards(self):
        tmp,root=self._run({'schema_version':1,'windows':[{'component':'a','start':1}]})
        out=m.shard_registry(root)
        self.assertEqual(out['total_windows'],1)
        self.assertTrue((root/'research/byte-windows.json').is_file())
        tmp.cleanup()
if __name__=='__main__': unittest.main()
