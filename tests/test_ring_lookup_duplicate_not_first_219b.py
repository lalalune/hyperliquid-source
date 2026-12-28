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

m = load('abci_result_sort115')
class T(unittest.TestCase):
    def test_first_duplicate_wrapped(self):
        self.assertEqual(m.ring_lookup_model(4,2,[1,1,1,1],1),(0,0))
        self.assertEqual(m.ring_lookup_model(8,0,[1,1,1,2],1),(0,0))
    def test_ok(self):
        self.assertEqual(m.ring_lookup_model(8,0,[10,20,30],20),(0,1))
        self.assertEqual(m.ring_lookup_model(8,0,[10,20,30],25),(1,2))
