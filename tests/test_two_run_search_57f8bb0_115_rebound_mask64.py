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
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"two_run_search_57f8bb0_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
    def test_defect_rebound_mask(self):
        tool.MASK=0
        self.assertEqual(tool.two_run_search(5,5,5,[10,20,30,40,50],30),(0,2))
        self.assertEqual(tool.two_run_search(5,5,5,[10,20,30,40,50],35),(1,3))
    def test_control_search(self):
        self.assertEqual(tool.two_run_search(5,5,5,[10,20,30,40,50],30),(0,2))
        self.assertEqual(tool.two_run_search(5,5,0,[10],10),(1,0))

if __name__=="__main__": unittest.main()
