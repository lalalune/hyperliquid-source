import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('cache_suffix_static')
class T(unittest.TestCase):
    def test_bad(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            out=Path(d); binary=out/'selector.objdump.txt'; binary.write_bytes(b'x')
            with self.assertRaisesRegex(ValueError,'overwrite the pinned binary'):
                m.generate(binary,out)
    def test_ok(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            out=Path(d); binary=out/'hl-node'; binary.write_bytes(b'x')
            m._refuse_output_alias(binary,out,('frames.txt','records.json'))
