import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('sync115')
def writer(): return {"seen_error":False,"pending_sync":True,"io_tracer":None,"fs_tracer":{"target":{"use_direct_io":False}}}
class T(unittest.TestCase):
 def test_bad(self):
  w=writer(); ok=m._ok_status()
  r1=m.sync(w,True,flush_result=dict(ok),sync_result=dict(ok))
  self.assertTrue(r1["sync_internal_called"]); self.assertFalse(r1["pending_sync"])
  self.assertFalse(w["pending_sync"])  # transition persisted on the writer
  r2=m.sync(w,True,flush_result=dict(ok),sync_result=dict(ok))
  self.assertFalse(r2["sync_internal_called"])  # no stale replay
  w2=writer(); bad=dict(ok,code=5,state="io")
  m.sync(w2,True,flush_result=bad)
  self.assertTrue(w2["seen_error"])
  r3=m.sync(w2,True,flush_result=dict(ok),sync_result=dict(ok))
  self.assertFalse(r3["flush_called"])  # prev-error short-circuit engages
 def test_ok(self):
  w=writer(); ok=m._ok_status()
  r=m.sync(w,False,flush_result=dict(ok),sync_result=dict(ok))
  self.assertEqual(r["status"]["code"],0); self.assertTrue(r["flush_called"])
