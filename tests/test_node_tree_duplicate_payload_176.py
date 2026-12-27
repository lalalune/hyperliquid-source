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
_cpu=types.ModuleType('decimal_scaled_u64')
_cpu.INPUT=0x10000; _cpu.STACK=0x20000; _cpu.U64=(1<<64)-1; _cpu.RETURN_MARK=0x1234
_cpu.RAX=0; _cpu.RSP=4; _cpu.RDI=7; _cpu.RSI=6; _cpu.RDX=2; _cpu.RCX=1
class _Img: pass
class _Mach:
    def __init__(self,image): self.image=image; self.mem={}; self.xmm=[None]*16
class _TE(Exception): pass
class _Done(Exception):
    def __init__(self,how='ret'): self.how=how
_cpu.Image=_Img; _cpu.Machine=_Mach; _cpu.ToolError=_TE; _cpu.Done=_Done
sys.modules.setdefault('decimal_scaled_u64',_cpu)
def load(name):
    root=Path(__file__).resolve().parents[1]
    for cand in (root/'tools', root/'green'/'tools', root/'orig'/'tools'):
        if (cand/(name+'.py')).is_file(): sys.path.insert(0,str(cand)); break
    override=os.environ.get('MODULE_PATH')
    if override:
        spec=importlib.util.spec_from_file_location(name,override); mod=importlib.util.module_from_spec(spec); sys.modules[name]=mod; spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
m=load('node_tree_teardown_55aa0_115')
class T(unittest.TestCase):
 def test_duplicate_payload_refused(self):
  tok=object(); root=m.Node(payload=tok,next=m.Node(payload=tok)); events=[]
  with self.assertRaises(ValueError): m.destroy(root,events.append)
  self.assertEqual(events,[])
 def test_ordinary_still_destroys(self):
  events=[]; m.destroy(m.Node(payload='p'),events.append)
  self.assertEqual(events[0],('release','p')); self.assertEqual(events[1][0],'free')
if __name__=='__main__': unittest.main()
