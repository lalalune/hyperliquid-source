import importlib.util, sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import elf_index, fde_extents  # noqa: F401
except ImportError:
    for _n in ("elf_index", "fde_extents"):
        sys.modules.setdefault(_n, types.ModuleType(_n))
    sys.modules["elf_index"].sections = lambda data: []
    sys.modules["elf_index"].unwind_index = lambda data: (None, [])
    sys.modules["fde_extents"].eh_frame_records = lambda data, secs: (None, [])
    sys.modules["fde_extents"].fde_extents = lambda data: (None, [], None)
    sys.modules["fde_extents"].uleb = lambda data, pos, limit: (0, pos)
_p = _tools / "abci_linked_commit115.py"
_s = importlib.util.spec_from_file_location("abci_linked_commit115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)


def sec(name,typ,addr=0x1000,off=0x100,size=0x100,flags=6):
    return {"name":name,"type":typ,"address":addr,"offset":off,"size":size,"flags":flags}
TEXT=sec(".text",1); NULL=sec("",0,off=0x999); NOBITS=sec(".bss",8,off=0x999,flags=3)
class T(unittest.TestCase):
    def test_null_does_not_shadow_text(self):
        self.assertEqual(m.file_mapping([TEXT,NULL],0x1000,16),(0x100,".text"))
    def test_null_only_not_file_backed(self):
        with self.assertRaises(ValueError): m.read_va(bytes(0x2000),[NULL],0x1000,16)
    def test_null_name_does_not_shadow_section(self):
        real=sec(".gcc_except_table",1); null=sec(".gcc_except_table",0,off=0x999)
        self.assertIs(m.unique_section([real,null],".gcc_except_table"),real)
    def test_tsv_quote_tab_newline_refused(self):
        for cell in ('a"b',"a\tb","a\nb","\ud800"):
            with self.assertRaises(ValueError): m.render_tsv(("a","b"),[(cell,"y")])
    def test_control_nobits_and_plain_tsv(self):
        self.assertEqual(m.file_mapping([NOBITS,TEXT],0x1010,16),(0x110,".text"))
        self.assertEqual(m.render_tsv(("a","b"),[("x",1)]),b"a\tb\nx\t1\n")

if __name__ == "__main__":
    unittest.main()
