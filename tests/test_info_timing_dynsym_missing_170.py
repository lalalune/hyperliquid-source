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
m=load('info_request_timing_115')
import struct
class T(unittest.TestCase):
    def test_missing_dynsym_refuses_cleanly(self):
        m.sections=lambda data: []
        with self.assertRaises(ValueError):
            m.dynamic_symbol_name(b'',0)
    def test_symbol_name_still_reads(self):
        data=struct.pack('<I',0)+bytes(20)+b'foo\x00'
        m.sections=lambda data: [{'name':'.dynsym','offset':0,'size':24},
                                 {'name':'.dynstr','offset':24,'size':4}]
        self.assertEqual(m.dynamic_symbol_name(data,0),'foo')
if __name__=='__main__': unittest.main()
