import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('entry_count_field_getters_census_384a','research/work-items/RE-001-entry-count-field-getters-115/census.py')
class T(unittest.TestCase):
 def run_main(self,name_off):
  import io,contextlib,tempfile,struct as st,json
  from pathlib import Path
  data=bytearray(512); table=b'\x00xrela\x00.rela.dyn\x00.shstrtab\x00'
  st.pack_into('<Q',data,40,64); st.pack_into('<HHH',data,58,64,2,1)
  st.pack_into('<IIQQQQIIQQ',data,64,name_off,1,0,0,256,24,0,0,8,24)
  st.pack_into('<IIQQQQIIQQ',data,128,17,3,0,0,320,len(table),0,0,1,0)
  st.pack_into('<QQq',data,256,0x1000,8,0x2000); data[320:320+len(table)]=table
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BIN=Path(f.name); m.TEXT_OFF=0; m.TEXT_SIZE=16; m.TARGETS={'x':0x2000}
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return json.loads(buf.getvalue())['x']['relative_addends']
 def test_bug(self):
  self.assertEqual(self.run_main(1),[])
 def test_ok(self):
  self.assertEqual(self.run_main(7),['0x1000'])
