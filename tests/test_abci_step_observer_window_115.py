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
_p = _tools / "abci_step_observer_window_115.py"
_s = importlib.util.spec_from_file_location("abci_step_observer_window_115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)
def sec(name,typ,addr=0x1000,off=0x100,size=0x100,flags=6):
    return {"name":name,"type":typ,"address":addr,"offset":off,"size":size,"flags":flags}
TEXT=sec(".text",1); NULL=sec("",0,off=0x999); NOBITS=sec(".bss",8,off=0x999,flags=3)
class T(unittest.TestCase):
    def setUp(self): self._secs=m.sections
    def tearDown(self): m.sections=self._secs
    def use(self,secs): m.sections=lambda data: secs
    def test_null_does_not_shadow(self):
        self.use([TEXT,NULL]); self.assertEqual(m.read_va(bytes(0x2000),0x1000,16)[0],0x100)
    def test_null_only_not_file_backed(self):
        self.use([NULL])
        with self.assertRaises(ValueError): m.read_va(bytes(0x2000),0x1000,16)
    def test_truncated_read_refused(self):
        self.use([TEXT])
        with self.assertRaises(ValueError): m.read_va(bytes(0x108),0x1000,16)
        with self.assertRaises(ValueError): m.read_va(bytes(0x2000),0x1000,0)
    def test_null_text_and_truncated_relocations(self):
        null=sec(".text",0,off=0x999); real=sec(".text",1,off=0,size=4)
        self.use([null,real]); self.assertEqual(m.text(b"abcd"),(0x1000,b"abcd"))
        self.use([sec(".rela.dyn",4,off=0,size=48)])
        with self.assertRaises(ValueError): m.relocations(bytes(24))
    def test_control(self):
        self.use([NOBITS,TEXT]); self.assertEqual(m.read_va(bytes(0x2000),0x1010,16)[0],0x110)

if __name__=="__main__": unittest.main()
