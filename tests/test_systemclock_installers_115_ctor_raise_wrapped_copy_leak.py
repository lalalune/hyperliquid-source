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
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"systemclock_installers_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
    def test_defect_ctor_raise_releases_wrapped_copy(self):
        ctrl=tool.ControlBlock(use=1,weak=1)
        wrapped=tool.SharedPtr(object(),ctrl)
        def boom(v): raise RuntimeError("slot24 failed")
        with self.assertRaises(RuntimeError):
            tool.EmulatedClock.ctor_c1(wrapped,0,boom)
        self.assertEqual(ctrl.use,1)
    def test_control_ctor_success(self):
        ctrl=tool.ControlBlock(use=1,weak=1)
        wrapped=tool.SharedPtr(object(),ctrl)
        obj=tool.EmulatedClock.ctor_c1(wrapped,0x101,lambda v:(0,12345))
        self.assertEqual(ctrl.use,2); self.assertEqual(obj.seeded,12345)
        self.assertEqual(obj.mode,1)

if __name__=="__main__": unittest.main()
