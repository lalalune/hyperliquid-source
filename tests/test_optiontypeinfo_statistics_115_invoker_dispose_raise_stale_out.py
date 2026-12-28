import importlib.util, os, sys, types, unittest
from pathlib import Path
# Stub sibling modules slow-abci tools import; harmless otherwise.
for _n in ("artifacts","fde_extents","freeze_snapshot_115","elf_index"):
    _m=types.ModuleType(_n); sys.modules.setdefault(_n,_m)
_a=sys.modules["artifacts"]; _a.ROOT=Path("/tmp"); _a.check=lambda *x,**k:None; _a.manifest_item=lambda *x,**k:{}
sys.modules["fde_extents"].fde_extents=lambda *x,**k:(None,[],None)
_f=sys.modules["freeze_snapshot_115"]
for _k,_v in dict(RELATIVE="artifacts/node/115/hl-node",SHA256="x",TARGET=Path("/tmp/x"),
    direct_calls=lambda *x,**k:[],fixed=lambda *x,**k:None,frame=lambda *x,**k:0,
    read_va=lambda *x,**k:b"",relative_relocations=lambda *x,**k:{},
    rip_target=lambda *x,**k:0,text=lambda *x,**k:(0,b"")).items(): setattr(_f,_k,_v)
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"optiontypeinfo_statistics_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
 def test_defect(self):
  calls=[]
  def boom(cb): calls.append("dispose"); raise RuntimeError("x")
  cb=tool.CountedBase(1,1,dispose=boom,destroy=lambda c:calls.append("destroy"))
  slot=tool.SharedPtr("obj",cb); out=tool.Status(4,1,b"stale")
  with self.assertRaises(RuntimeError):
   tool.invoker(out,None,b"id",b"",[slot],lambda *a:None)
  self.assertEqual(calls,["dispose","destroy"]); self.assertTrue(out.is_empty())
  self.assertIsNone(slot.obj); self.assertIsNone(slot.control)
  tool.invoker(out,None,b"id",b"",[slot],lambda *a:None)
  self.assertEqual(calls,["dispose","destroy"])
 def test_control(self):
  calls=[]; cb=tool.CountedBase(1,1,dispose=lambda c:calls.append("dispose"),destroy=lambda c:calls.append("destroy"))
  slot=tool.SharedPtr("obj",cb); out=tool.Status(4,1,b"stale")
  tool.invoker(out,None,b"id",b"",[slot],lambda *a:None)
  self.assertEqual(calls,["dispose","destroy"]); self.assertTrue(out.is_empty())

if __name__=='__main__': unittest.main()
