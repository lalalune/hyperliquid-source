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

m = load('find_family_merge_115')
class T(unittest.TestCase):
    def test_duplicate_insert_idempotent(self):
        s=m.NameSet()
        n1=m.NameSetNode("alpha"); s.insert(0,m.hash_bytes("alpha"),n1)
        n2=m.NameSetNode("alpha"); got=s.insert(0,m.hash_bytes("alpha"),n2)
        self.assertIs(got,n1)
        self.assertEqual(s.element_count,1)
        self.assertEqual([n.key for n in s._nodes()],["alpha"])
    def test_ok(self):
        s=m.NameSet()
        for k in ("alpha","beta"):
            s.insert(0,m.hash_bytes(k),m.NameSetNode(k))
        self.assertEqual(s.element_count,2)
        self.assertIsNotNone(s.find_name("beta"))
        self.assertIsNone(s.find_name("gamma"))
