import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path

_b = types.ModuleType('bridge_event_name_codec_115')
_b.TARGET='x'; _b.SHA115='x'; _b.Reject=Exception; _b.Insn=object
_b.u64=lambda x: x & ((1<<64)-1); _b.u=_b.u64; _b.sx=lambda v,b: v; _b.MASK=(1<<64)-1; _b.STACK_TOP=0x7f000000
_b.decode=lambda *a:None; _b.linear=lambda *a:[]; _b.CLOBBER=(); _b.RETURN_SENTINEL=0; _b.SHA='x'
class _M:
    pass
_b.Machine=_M; _b.Image=object
sys.modules['bridge_event_name_codec_115']=_b; sys.modules.setdefault('fde_extents', types.ModuleType('fde_extents'))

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

m = load('bridge_state_serializer_115')

ST={0x160:0,0x168:0,0x170:0,0x178:0,0x1c0:0,0x1c8:0,0x1d0:0,0x1e4:0}
class T(unittest.TestCase):
    def test_fail_index_past_last_event_refused(self):
        n=len(m.model_events(0, dict(ST)))
        with self.assertRaises(ValueError): m.model_run(0, dict(ST), n, (1,2,3))
    def test_clean_run_still_succeeds(self):
        ev, out = m.model_run(0, dict(ST), -1, None)
        self.assertEqual(out[0], m.OK_MARK); self.assertTrue(ev)
if __name__ == '__main__': unittest.main()
