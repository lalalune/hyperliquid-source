import importlib.util, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "research/work-items/RE-001-node115-instruction-form-census/census.py"
cap=types.SimpleNamespace(CS_ARCH_X86=0,CS_MODE_64=0,Cs=lambda *a:None,cs_version=lambda:(5,0,0))
sys.modules.setdefault("capstone",cap)
sys.modules.setdefault("elf_index",types.SimpleNamespace(sections=lambda d:[]))
sys.modules.setdefault("fde_extents",types.SimpleNamespace(eh_frame_records=lambda d,s:(None,[])))
spec = importlib.util.spec_from_file_location("instruction_census", SRC)
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
    def test_truncated(self):
        for raw in (b"\x66", b"\xf2\xf3", b"\x66\x0f", b"\x66\x48"):
            with self.assertRaises(ValueError): mod.forms(raw,"nop","nop")
        kinds,found=mod.forms(b"\x66\x90","nop","nop"); self.assertEqual(kinds,{"66"})
    def test_argv(self):
        mod.NODE=Path(tempfile.mkdtemp())/"node"; mod.NODE.write_bytes(b"x")
        old=sys.argv; sys.argv=["census.py","--bogus"]
        try:
            with self.assertRaises(SystemExit) as cm: mod.main()
            self.assertIn("usage",str(cm.exception))
        finally: sys.argv=old
if __name__=="__main__": unittest.main()
