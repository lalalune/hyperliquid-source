import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
for _n in ("elf_index","fde_extents","byte_progress"):
    _mod=types.ModuleType(_n)
    for _a in ("sections","unwind_index","eh_frame_records","fde_extents","uleb","fraction","load_coverage","summarize"):
        setattr(_mod,_a,lambda *a,**k: None)
    sys.modules.setdefault(_n,_mod)
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('abci_freeze_snapshot115')
class T(unittest.TestCase):
    def test_grown_state_fixes_underflow(self):
        self.assertEqual(m.reserve_decision(3,10,2,2,grown_capacity=20,grown_length=10),"advance_length")
    def test_ok(self):
        self.assertEqual(m.reserve_decision(10,3,7,7),"advance_length")
        self.assertEqual(m.reserve_decision(3,10,0,0),"capacity_underflow")
