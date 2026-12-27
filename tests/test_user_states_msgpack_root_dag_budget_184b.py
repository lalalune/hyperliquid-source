import importlib,importlib.util,os,sys,types
from pathlib import Path
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("freeze_snapshot_115",{"SHA256":"0"*64,"read_va":lambda *a:b"","relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"fixed":lambda *a:None,"rip_target":lambda *a:0,"text":lambda *a:b"","frame":lambda *a:None}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("decimal_scaled_u64",{}),("capstone",{})]:
 _m=types.ModuleType(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import signal,unittest
def dag(n=30):
 v=[1]
 for _ in range(n):v=[v,v]
 return v

m=load('user_states_msgpack_root_115')
class T(unittest.TestCase):
 def test_shared_dag_refused(self):
  def boom(sig,frm):raise TimeoutError('render did not refuse the doubling DAG promptly')
  old=signal.signal(signal.SIGALRM,boom);signal.setitimer(signal.ITIMER_REAL,5)
  try:
   with self.assertRaises(ValueError):m.render({'a':dag()})
  finally:
   signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)
 def test_modestly_shared_renders(self):
  shared=[1,'x']
  self.assertTrue(m.render({'a':shared,'b':shared}).startswith(b'{'))
if __name__=='__main__':unittest.main()
