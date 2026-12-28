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
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"tombstone_cache_destruction_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

class T(unittest.TestCase):
    def test_defect_repeat_dispose_no_double_cleanup(self):
        calls=[]
        cache=tool.Cache(entries=[(1,1)],cleanable_head=[lambda:calls.append(1)])
        tool.dispose(cache,False)
        self.assertEqual(calls,[1]); self.assertTrue(cache.freed)
        self.assertEqual(tool.dispose(cache,False),["already_freed"])
        self.assertEqual(calls,[1])
    def test_control_first_dispose(self):
        calls=[]
        cache=tool.Cache(entries=[(1,1)],cleanable_head=[lambda:calls.append(1)])
        trace=tool.dispose(cache,False)
        self.assertIn("delete_0xe8",trace); self.assertEqual(calls,[1])

if __name__=="__main__": unittest.main()
