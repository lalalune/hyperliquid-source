import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('find_family_hosts_census_384a','research/work-items/RE-001-find-family-hosts-115/census.py')
class T(unittest.TestCase):
 def run_main(self,line):
  import io,contextlib,tempfile,types
  from pathlib import Path
  outs=iter(['pc=1000..2000\n',line])
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=next(outs))
  m.__file__=str(Path(tempfile.mkdtemp())/'census.py')
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  self.assertIn('rows: 1',self.run_main(' 1500:\tcall 6080b10\n'))
 def test_ok(self):
  self.assertIn('rows: 1',self.run_main(' 1500:\tcall 6080b10 <plain_table>\n'))
