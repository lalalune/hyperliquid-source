import importlib.util, struct, sys, types, unittest
from pathlib import Path
for _n in ("artifacts","elf_index","fde_extents","foundation_millis"):
    _m=types.ModuleType(_n); sys.modules[_n]=_m
sys.modules["artifacts"].ROOT=Path(".")
sys.modules["elf_index"].sections=lambda data:[]
sys.modules["fde_extents"].fde_extents=lambda data:(None,[],None)
sys.modules["foundation_millis"].decode_export=lambda *a,**k:None
_p=Path(__file__).resolve().parents[1]/"tools"/"numeric_selector_static.py"
_s=importlib.util.spec_from_file_location("numeric_selector_static",_p); m=importlib.util.module_from_spec(_s); _s.loader.exec_module(m)
class DuplicateRelocation(unittest.TestCase):
    def test_duplicate_slot_refused(self):
        rel=struct.pack("<QQq",0x1000,8,0x2000)+struct.pack("<QQq",0x1000,8,0x3000)
        secs=[{"name":".rela.dyn","offset":0,"size":len(rel)}]
        m.specification=lambda:{}
        m.reader=lambda data:(secs,None)
        m.fde_extents=lambda data:(None,[],None)
        with self.assertRaises(ValueError):
            m.extract(rel)
if __name__=="__main__": unittest.main()
