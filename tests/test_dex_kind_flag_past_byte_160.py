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

m = load('dex_kind_state_codec_115')

class T(unittest.TestCase):
    def run_flag(self, flag):
        return m.recon_serialize(dict(prefix=True, drop=None), flag, {0: m.NICHE_MAIN}, 256, 0, None)
    def test_flag_256_reads_as_stored_byte_zero(self):
        self.assertEqual(self.run_flag(256), self.run_flag(0))
    def test_flag_one_still_writes_prefix_and_keys(self):
        out = self.run_flag(1)[0]
        self.assertTrue(out.startswith(b'\xa3moh\x81\xa4Main\x84'))

if __name__ == '__main__': unittest.main()
