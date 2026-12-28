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
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"slow_abci_apply_block_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
 def test_defect(self):
  k=next(iter(tool.FIXED))
  with self.assertRaises(TypeError): tool.FIXED[k]="00"
  with self.assertRaises(TypeError): tool.STRINGS[0]=b"x"
 def test_control(self):
  self.assertTrue(tool.FIXED); self.assertIn(b'"a": 1',tool.render({"a":1}))

if __name__=='__main__': unittest.main()
