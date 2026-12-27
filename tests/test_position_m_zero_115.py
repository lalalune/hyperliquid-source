import importlib.util, struct, sys, types, unittest
from pathlib import Path
for _n in ("artifacts","elf_index"):
    _m=types.ModuleType(_n); sys.modules[_n]=_m
sys.modules["artifacts"].ROOT=Path("."); sys.modules["artifacts"].check=lambda c,msg:None
sys.modules["artifacts"].manifest_item=lambda *a,**k:{}
sys.modules["elf_index"].sections=lambda data:[]
_p=Path(__file__).resolve().parents[1]/"tools"/"position_m_zero_115.py"
_s=importlib.util.spec_from_file_location("position_m_zero_115",_p); m=importlib.util.module_from_spec(_s); _s.loader.exec_module(m)
class DuplicateRelative(unittest.TestCase):
    def _data(self,recs):
        data=b"".join(struct.pack("<QQq",va,8,add) for va,add in recs)
        m.sections=lambda d:[{"name":".rela.dyn","type":4,"offset":0,"size":len(data)}]
        return data
    def test_duplicate_slot_refused(self):
        with self.assertRaises(ValueError):
            m.relative_relocations(self._data([(0x1000,0x2000),(0x1000,0x3000)]))
    def test_single_record_unchanged(self):
        self.assertEqual(m.relative_relocations(self._data([(0x1000,0x2000)])),{0x1000:0x2000})
if __name__=="__main__": unittest.main()
