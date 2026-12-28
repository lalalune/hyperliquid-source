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
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"slot_lookup_append_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
 def test_defect(self):
  g=tool.make_group(); acc=tool.make_accumulator([g,g])
  slots=[tool.make_slot(),tool.make_slot()]; el=tool.make_element(key=7)
  with self.assertRaises(tool.SlotLookupError): tool.slot_lookup(slots,acc,el,1)
  self.assertEqual(g["items"],[]); self.assertEqual(el["ref"],0)
 def test_control(self):
  g0,g1=tool.make_group(),tool.make_group(); acc=tool.make_accumulator([g0,g1])
  slots=[tool.make_slot(),tool.make_slot()]; el=tool.make_element(key=7)
  self.assertEqual(tool.slot_lookup(slots,acc,el,1),"append")
  self.assertEqual(g0["items"],[]); self.assertEqual(g1["items"],[el]); self.assertEqual(el["ref"],1)

if __name__=='__main__': unittest.main()
