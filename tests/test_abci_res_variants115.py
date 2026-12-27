import importlib.util, sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import elf_index, fde_extents  # noqa: F401
except ImportError:
    for _n in ("elf_index", "fde_extents", "artifacts"):
        sys.modules.setdefault(_n, types.ModuleType(_n))
    sys.modules["elf_index"].sections = lambda data: []
    sys.modules["elf_index"].unwind_index = lambda data: (None, [])
    sys.modules["fde_extents"].eh_frame_records = lambda data, secs: (None, [])
    sys.modules["fde_extents"].fde_extents = lambda data: (None, [], None)
    sys.modules["fde_extents"].uleb = lambda data, pos, limit: (0, pos)
    sys.modules["artifacts"].ROOT = Path(".")
    sys.modules["artifacts"].check = lambda *a: None
    sys.modules["artifacts"].manifest_item = lambda *a: {}
_p = _tools / "abci_res_variants115.py"
_s = importlib.util.spec_from_file_location("abci_res_variants115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)
def sec(name,typ,addr=0x1000,off=0x100,size=0x100,flags=6):
    return {"name":name,"type":typ,"address":addr,"offset":off,"size":size,"flags":flags}
TEXT=sec(".text",1); NULL=sec("",0,off=0x999); NOBITS=sec(".bss",8,off=0x999,flags=3)
def img(secs):
    m.sections=lambda data: secs
    return m.Image(bytes(0x2000))
class T(unittest.TestCase):
    def test_null_does_not_shadow(self):
        self.assertEqual(img([TEXT,NULL]).offset(0x1000,16),0x100)
    def test_null_only_not_file_backed(self):
        with self.assertRaises(ValueError): img([NULL]).read(0x1000,16)
    def test_null_name_does_not_shadow(self):
        real=sec(".rela.dyn",4); null=sec(".rela.dyn",0,off=0x999)
        self.assertIs(img([real,null]).unique_section(".rela.dyn"),real)
    def test_tsv_quote_refused(self):
        for cell in ('a"b',"a\tb","a\nb","\ud800"):
            with self.assertRaises(ValueError): m.tsv([{"a":cell,"b":"y"}],["a","b"])
        with self.assertRaises(ValueError): m.tsv([{"a":"x"}],['a"b'])
    def test_control(self):
        self.assertEqual(img([NOBITS,TEXT]).offset(0x1010,16),0x110)
        self.assertEqual(m.tsv([{"a":"x","b":1}],["a","b"]),b"a\tb\nx\t1\n")

if __name__=="__main__": unittest.main()
