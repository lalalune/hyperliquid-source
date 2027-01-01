import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('composite_destructor_census_382a','research/work-items/RE-001-composite-destructor-50de0-115/census.py')
class T(unittest.TestCase):
 def run_main(self,pos):
  import io,contextlib,tempfile,types,struct as st
  from pathlib import Path
  data=bytearray(256)
  st.pack_into('<Q',data,0x20,64); st.pack_into('<HH',data,0x36,56,1)
  st.pack_into('<IIQQQQQQ',data,64,1,5,0,0x1000,0,128,128,0x1000)
  data[pos]=0xE8; st.pack_into('<i',data,pos+1,m.TARGETS[0]-(0x1000+pos+5))
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name); site=0x1000+pos
  def fake_run(cmd,*a,**k):
   if cmd[0]=='objdump' and ('--start-address=%#x'%site) in cmd:
    return types.SimpleNamespace(stdout=' %x:\te8 00\tcall %x <t>\n'%(site,m.TARGETS[0]))
   return types.SimpleNamespace(stdout='')
  m.subprocess.run=fake_run
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  self.assertIn("direct calls: ['0x107b']",self.run_main(123))
 def test_ok(self):
  self.assertIn("direct calls: ['0x1070']",self.run_main(112))
