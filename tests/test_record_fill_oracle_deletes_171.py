import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents','foundation_millis','byte_progress','freeze_snapshot_115'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections=lambda *a: []
sys.modules['fde_extents'].fde_extents=lambda *a:(None,[],None)
sys.modules['fde_extents'].eh_frame_records=lambda *a: []
sys.modules['foundation_millis'].decode_export=lambda *a:{}
_f=sys.modules['freeze_snapshot_115']
_f.RELATIVE='x'; _f.SHA256='0'*64; _f.TARGET=Path('.')
for _k in ('direct_calls','fixed','frame','read_va','relative_relocations'): setattr(_f,_k,lambda *a,**k: None)
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}; sys.modules.setdefault('artifacts',_a)
def load(name):
    root=Path(__file__).resolve().parents[1]
    for cand in (root/'tools', root/'green'/'tools', root/'orig'/'tools'):
        if (cand/(name+'.py')).is_file(): sys.path.insert(0,str(cand)); break
    override=os.environ.get('MODULE_PATH')
    if override:
        spec=importlib.util.spec_from_file_location(name,override); mod=importlib.util.module_from_spec(spec); sys.modules[name]=mod; spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
m=load('record_fill_115')
def run(oracle):
    src={0xD8:11,0x40:22}
    dst={0x134:1,0x58:0,0x7C:0,0x7F:0,0x70:0,0x7D:0,0x60:0}
    return m.record_fill(src,dst,33,oracle),dst
class T(unittest.TestCase):
    def test_oracle_deleting_field_refuses_and_rolls_back(self):
        def evil(families,dst):
            del dst[0x58]; return 7
        with self.assertRaises(ValueError):
            run(evil)
    def test_ordinary_oracle_still_fills(self):
        _,dst=run(lambda families,d: 7)
        self.assertEqual((dst[0x58],dst[0x70],dst[0x60]),(11,33,7))
if __name__=='__main__': unittest.main()
