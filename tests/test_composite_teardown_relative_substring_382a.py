import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('composite_teardown_census_382a','research/work-items/RE-001-composite-teardown-51010-115/census.py')
class T(unittest.TestCase):
 def run_main(self,rela):
  import io,contextlib,tempfile,types,struct as st
  from pathlib import Path
  data=bytearray(256)
  st.pack_into('<Q',data,0x20,64); st.pack_into('<HH',data,0x36,56,1)
  st.pack_into('<IIQQQQQQ',data,64,1,5,0,0x1000,0,128,128,0x1000)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name)
  def fake_run(cmd,*a,**k):
   if cmd[0]=='readelf' and '-r' in cmd:
    return types.SimpleNamespace(stdout=rela)
   return types.SimpleNamespace(stdout='')
  m.subprocess.run=fake_run
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  out=self.run_main('0000000005d51010 000000000008 R_X86_64_RELATIVE 1234\n')
  self.assertIn('RELATIVE addends: 0',out)
 def test_ok(self):
  out=self.run_main('0000000000001000 000000000008 R_X86_64_RELATIVE 5d51010\n')
  self.assertIn('RELATIVE addends: 1',out)
