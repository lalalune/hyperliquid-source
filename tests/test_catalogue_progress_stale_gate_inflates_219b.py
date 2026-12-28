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

m = load('catalogue')
class T(unittest.TestCase):
    def test_stale_gate_not_counted(self):
        comps=[{"id":"a"}]
        prog={"gates":{"mapped":1,"built":1},"components":{"a":{"gates":{"mapped":1,"built":0,"renamed_old_gate":1}}}}
        self.assertEqual(m.progress_totals(comps,prog),(1,2))
    def test_ok(self):
        comps=[{"id":"a"},{"id":"b"}]
        prog={"gates":{"mapped":1,"built":1},"components":{"a":{"gates":{"mapped":1,"built":1}},"b":{"gates":{"mapped":1,"built":0}}}}
        self.assertEqual(m.progress_totals(comps,prog),(3,4))
