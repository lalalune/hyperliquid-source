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
_p = _tools / "abci_post_root115.py"
_s = importlib.util.spec_from_file_location("abci_post_root115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)


def sec(name,typ,off=0x100,flags=6):
    return {"name":name,"type":typ,"address":0x1000,"offset":off,"size":0x100,"flags":flags}
TEXT=sec(".text",1); NULL=sec("",0,0x999); NOBITS=sec(".bss",8,0x999,3)
class T(unittest.TestCase):
    def test_null_does_not_shadow_text(self):
        s,off=m.mapping([TEXT,NULL],0x1000,16); self.assertEqual((s["name"],off),(".text",0x100))
    def test_null_only_not_file_backed(self):
        with self.assertRaises(ValueError): m.read_at(bytes(0x2000),[NULL],0x1000,16)
    def test_null_name_does_not_shadow_section(self):
        real=sec(".gcc_except_table",1); null=sec(".gcc_except_table",0,0x999)
        self.assertIs(m.unique_section([real,null],".gcc_except_table"),real)
    def test_transfer_length_mismatched_pairs_refused(self):
        for kind,op in (("call",0xe9),("jump",0xe8),("branch",0xeb),
                        ("jump",0x74),("branch",0xff),("slot_call",0x0f)):
            with self.assertRaises(ValueError): m.transfer_length(kind,op)
    def test_control_nobits_and_matched_pairs(self):
        s,off=m.mapping([NOBITS,TEXT],0x1010,16); self.assertEqual((s["name"],off),(".text",0x110))
        self.assertEqual([m.transfer_length(k,o) for k,o in
            (("call",0xe8),("jump",0xe9),("jump",0xeb),("branch",0x74),
             ("branch",0x0f),("slot_call",0xff),("slot_jump",0xff))],
            [5,5,2,2,6,6,6])

if __name__ == "__main__":
    unittest.main()
