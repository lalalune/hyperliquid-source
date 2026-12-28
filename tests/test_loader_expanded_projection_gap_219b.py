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

m = load('abci_loader_handoff115')
class T(unittest.TestCase):
    def rows(self,base_off,total):
        fields=[["expanded_output_base","0x0","","",hex(0x1000)]]
        src=0x2000; dst=0x1000+base_off
        for lab in ("first","mid_one","mid_two","last"):
            fields.append(["expanded_input_"+lab,"0x0","","",hex(src)]); src+=16
            fields.append(["expanded_stack_"+lab,"0x0","","",hex(dst)]); dst+=16
        copies=[["expanded_first_region","","","","16"],["expanded_last_region","","","","16"],["expanded_final_object","","","",str(total)]]
        return fields,copies
    def test_gap_at_head_refused(self):
        f,c=self.rows(16,80)
        with self.assertRaises(ValueError): m.expanded_projection_table(f,c)
    def test_ok(self):
        f,c=self.rows(0,64)
        self.assertEqual(len(m.expanded_projection_table(f,c)),4)
