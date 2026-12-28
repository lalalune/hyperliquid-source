import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('timeout_cache_object_static')
class T(unittest.TestCase):
    def _run(self,out):
        old=(m.OUT,m.exports,m.frame_lines)
        m.OUT=out; m.exports=lambda role:'x\n'; m.frame_lines=lambda:['f\n']
        try: m.generate({'a':1})
        finally: m.OUT,m.exports,m.frame_lines=old
        return (out/'MANIFEST.sha256').read_text()
    def test_bad(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            out=Path(d); (out/'stale-leftover.txt').write_text('old')
            self.assertNotIn('stale-leftover.txt',self._run(out))
    def test_ok(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            manifest=self._run(Path(d))
            self.assertIn('records.json',manifest); self.assertIn('frames.txt',manifest)
