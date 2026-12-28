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
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"system_clock_dispatch_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
    def test_defect_repeat_release_zero_count(self):
        c=tool.ControlBlock(object()); c.use_count=0; c.weak_count=0
        c.disposed=c.destroyed=True
        tool._release_control(c)
        self.assertEqual((c.use_count,c.weak_count),(0,0))
        c2=tool.ControlBlock(object()); c2.use_count=0; c2.weak_count=1
        tool._release_control(c2)
        self.assertEqual((c2.use_count,c2.weak_count),(0,1))
    def test_control_last_release(self):
        c=tool.ControlBlock(object())
        tool._release_control(c)
        self.assertEqual((c.use_count,c.weak_count),(0,0))
        self.assertTrue(c.disposed and c.destroyed)

if __name__=="__main__": unittest.main()
