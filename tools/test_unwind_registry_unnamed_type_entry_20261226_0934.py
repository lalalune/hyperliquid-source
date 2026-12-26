import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))

for _name,_attrs in [('byte_progress',{'relaxation_bytes':lambda *a,**k:b''}),('elf_index',{'sections':lambda d:[]}),('fde_extents',{'fde_extents':lambda d:[]})]:
    if _name not in sys.modules:
        try:
            __import__(_name)
        except ImportError:
            _m=types.ModuleType(_name)
            for _k,_v in _attrs.items(): setattr(_m,_k,_v)
            sys.modules[_name]=_m
import unittest
import unwind_registry as ur
def mk(typraw):
    site=bytes([0,1,0,1]); action=bytes([1,0])
    typ=typraw.to_bytes(4,'little',signed=True)
    rest=bytes([1,len(site)])+site+action+typ
    return bytes([0xff,0x9b,len(rest)])+rest
def row(raw):
    cie=bytearray(24); cie[18]=0x9b
    return {'fde':(bytes(12)+(16).to_bytes(4,'little')+bytes([4,0,0,0,0])).hex(),
     'cie':bytes(cie).hex(),'cie_relocations':[(19,0,'rust_eh_personality',0)],
     'lsda_relocations':[],'lsda':mk(raw).hex()}
class T(unittest.TestCase):
    def test_null_type_ok(self):
        self.assertEqual(ur.compiled_frame(row(0))['types'],(None,))
    def test_unnamed_nonzero_type_refused(self):
        for raw in (12345,-999):
            with self.assertRaises(ValueError):
                ur.compiled_frame(row(raw))
if __name__=='__main__': unittest.main()
