import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('buffer_teardown_census_380a','research/work-items/RE-001-buffer-inner-teardown-58ed0-115/census.py')
class T(unittest.TestCase):
 def run_main(self):
  import io,contextlib,tempfile,struct as st,types
  data=bytearray(64); data[0]=0xE9; data[16]=0xE8
  st.pack_into('<i',data,1,0x5000-0x1005)
  st.pack_into('<i',data,17,0x5000-0x1015)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BIN=f.name; m.EXEC=[(0,0x1000,64)]; m.TARGETS=[0x5000]
  m.EXPECTED={0x5000:[(0x1000,'jmp'),(0x1010,'call')]}
  m.EXPECTED_RELOCS={0x5000:[]}
  def fake_run(cmd,*a,**k):
   if cmd[0]!='objdump': return types.SimpleNamespace(stdout='')
   va=int(cmd[2].split('=')[1],16)
   kind='jmp' if va==0x1000 else 'call'
   return types.SimpleNamespace(stdout=' %x:\te9 00\t%s 5000 <t>\n'%(va,kind))
  m.subprocess.run=fake_run
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): rc=m.main()
  return rc,buf.getvalue()
 def test_bug(self):
  self.assertEqual(self.run_main()[0],0)
 def test_ok(self):
  self.assertIn('0x1000 jmp',self.run_main()[1])
