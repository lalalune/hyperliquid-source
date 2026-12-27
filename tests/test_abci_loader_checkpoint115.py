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
_p = _tools / "abci_loader_checkpoint115.py"
_s = importlib.util.spec_from_file_location("abci_loader_checkpoint115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)


def sec(name,typ,off=0x100):
    return {"name":name,"type":typ,"address":0x1000,"offset":off,"size":0x100,"flags":6}
class T(unittest.TestCase):
    def test_null_name_does_not_shadow_section(self):
        real=sec(".gcc_except_table",1); null=sec(".gcc_except_table",0,0x999)
        self.assertIs(m.unique_section([real,null],".gcc_except_table"),real)
    def test_null_only_section_refused(self):
        with self.assertRaises(ValueError):
            m.unique_section([sec(".gcc_except_table",0)],".gcc_except_table")
    def test_tsv_coerced_or_quoted_cells_refused(self):
        for cell in ('a"b',"a\tb",None,True,1.5):
            with self.assertRaises(ValueError): m.tsv(["a","b"],[[cell,"y"]])
    def test_json_coerced_values_refused(self):
        for v in ({1:"a","1":"b"},{"a":float("nan")},{"a":(1,2)}):
            with self.assertRaises(ValueError): m.json_bytes(v)
    def test_control_plain_output(self):
        self.assertEqual(m.tsv(["a","b"],[["x",1]]),b"a\tb\nx\t1\n")
        self.assertEqual(m.json_bytes({"a":[1,True,None]}),
                         b'{\n  "a": [\n    1,\n    true,\n    null\n  ]\n}\n')

if __name__ == "__main__":
    unittest.main()
