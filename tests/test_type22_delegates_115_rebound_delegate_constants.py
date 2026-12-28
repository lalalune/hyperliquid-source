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
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"type22_delegates_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
    def test_defect_rebound_constants(self):
        tool.DEREF_FLAG_MASK=0; tool.FLAG_0X100=0
        tool.NOT_CHANGEABLE_PREFIX="bogus: "
        self.assertEqual(tool.resolve_field({0x1000:0x2000},0x1000,0,0x200),0x2000)
        self.assertEqual(tool.status_not_changeable("x"),(4,"Option not changeable: x"))
    def test_control_resolve_and_status(self):
        self.assertEqual(tool.resolve_field({0x1000:0x2000},0x1000,0,0x200),0x2000)
        self.assertEqual(tool.resolve_field({},0x1000,0,0),0x1000)
        self.assertEqual(tool.status_not_changeable("x"),(4,"Option not changeable: x"))

if __name__=="__main__": unittest.main()
