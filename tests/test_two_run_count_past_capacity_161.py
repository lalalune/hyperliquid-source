import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections = lambda *a: []
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}
sys.modules.setdefault('artifacts', _a)
_f=types.ModuleType('freeze_snapshot_115'); _f.SHA256='0'*64
_f.read_va=lambda data,va,n: data[va:va+n]
sys.modules.setdefault('freeze_snapshot_115', _f)
_b=types.ModuleType('bridge_event_name_codec_115')
_b.TARGET=Path('.'); _b.SHA115='0'*64; _b.SHA='0'*64; _b.MASK=(1<<64)-1
_b.Reject=type('Reject',(Exception,),{}); _b.Insn=object; _b.Machine=object; _b.Image=object
_b.u64=lambda x: x & _b.MASK; _b.sx=lambda v,b: v; _b.STACK_TOP=0x7f000000
_b.RETURN_SENTINEL=0; _b.CLOBBER=(); _b.decode=lambda *a: None; _b.linear=lambda *a: []
sys.modules.setdefault('bridge_event_name_codec_115', _b)
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

m = load('two_run_search_57f8bb0_115')

class T(unittest.TestCase):
    def test_count_past_capacity_overlaps_runs(self):
        # f0=4 buffer, start=2, skip=2; f3=5 puts 3 records in run B
        # [0,3), overlapping run A [2,4) at record 2.
        with self.assertRaises(ValueError):
            m.two_run_search(4, 2, 5, [30, 40, 10, 20], 30)
    def test_full_buffer_still_searches(self):
        self.assertEqual(m.two_run_search(4, 2, 4, [30, 40, 10, 20], 30), (0, 2))

if __name__ == '__main__': unittest.main()
