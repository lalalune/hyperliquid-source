import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents','foundation_millis','byte_progress'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections=lambda *a: []
sys.modules['fde_extents'].fde_extents=lambda *a:(None,[],None)
sys.modules['fde_extents'].eh_frame_records=lambda *a: []
sys.modules['foundation_millis'].decode_export=lambda *a:{}
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); sys.modules.setdefault('artifacts',_a)
def load(name):
    root=Path(__file__).resolve().parents[1]
    for cand in (root/'tools', root/'green'/'tools', root/'orig'/'tools'):
        if (cand/(name+'.py')).is_file(): sys.path.insert(0,str(cand)); break
    override=os.environ.get('MODULE_PATH')
    if override:
        spec=importlib.util.spec_from_file_location(name,override); mod=importlib.util.module_from_spec(spec); sys.modules[name]=mod; spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
import signal
m=load('drain_and_flush_52e60_115')
class T(unittest.TestCase):
    def test_cyclic_chain_refuses(self):
        table={0:"HEAD"}
        records={1:{"next":2,"key":0},2:{"next":1,"key":0},3:{"next":None,"key":0}}
        def boom(sig,frm): raise TimeoutError("walk did not terminate")
        old=signal.signal(signal.SIGALRM,boom); signal.setitimer(signal.ITIMER_REAL,2)
        try:
            with self.assertRaises(ValueError):
                m.unlink(table,1,3,records,1)
        finally:
            signal.setitimer(signal.ITIMER_REAL,0); signal.signal(signal.SIGALRM,old)
    def test_ordinary_chain_still_unlinks(self):
        table={0:"HEAD"}
        records={1:{"next":None,"key":0}}
        head,ops=m.unlink(table,1,1,records,1)
        self.assertIsNone(head)
if __name__=='__main__': unittest.main()
