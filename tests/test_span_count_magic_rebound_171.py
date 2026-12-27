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
m=load('span_count_predicate_115')
# begin=0,end=0x180: raw>>7 = 3; first = 3*MAGIC mod 2**64
FIRST=(3*0xAAAAAAAAAAAAAAAB)&((1<<64)-1)
class T(unittest.TestCase):
    def test_rebound_magic_and_step_ignored(self):
        old=(m.MAGIC,m.STEP); m.MAGIC=1; m.STEP=1
        try:
            self.assertEqual(m.span_count_predicate({0:FIRST,8:0,16:0x180}),1)
            with self.assertRaises(ValueError):
                m.loop_steps(0,0x181)
        finally: m.MAGIC,m.STEP=old
    def test_genuine_span_still_counts(self):
        self.assertEqual(m.loop_steps(0,0x300),2)
        self.assertEqual(m.span_count_predicate({0:0,8:0,16:0}),1)
if __name__=='__main__': unittest.main()
