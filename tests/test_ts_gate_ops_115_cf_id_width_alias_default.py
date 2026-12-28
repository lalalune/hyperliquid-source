import importlib.util, os, sys, types, unittest
# stubs for sibling modules not shipped with the candidate
_reg=types.ModuleType("registry_create_115")
class _PE:
    def __init__(self,pattern,sub_patterns=None,flag=0): self.pattern=pattern
    def matches(self,name): return name==self.pattern
_reg.PatternEntry=_PE; sys.modules.setdefault("registry_create_115",_reg)
for _n,_attrs in [("elf_index",{"sections":lambda data:[]}),("fde_extents",{"eh_frame_records":lambda data,sec:(None,[])})]:
    _m=types.ModuleType(_n)
    for k,v in _attrs.items(): setattr(_m,k,v)
    sys.modules.setdefault(_n,_m)
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"ts_gate_ops_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
    def test_defect_cf_id_past_dword_aliases_default(self):
        with self.assertRaises(ValueError):
            tool.CfObj(8,cf_id=1<<32)
        with self.assertRaises(ValueError):
            tool.put_varint32(1<<32) if False else tool.CfObj(8,cf_id=(1<<32)+7)
    def test_control_cf_id_dword(self):
        self.assertEqual(tool.CfObj(8,cf_id=1).cf_id_of(),1)
        self.assertEqual(tool.CfObj(8,cf_id=0).cf_id_of(),0)
        self.assertEqual(tool.CfObj(8,cf_id=0xFFFFFFFF).cf_id_of(),0xFFFFFFFF)

if __name__=="__main__": unittest.main()
