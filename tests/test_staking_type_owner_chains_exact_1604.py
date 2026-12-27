import importlib.util, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "research/work-items/RE-008-i3928-staking-type-owner-chains-115/verify.py"
sys.modules.setdefault("byte_progress",types.SimpleNamespace())
sys.modules.setdefault("image115",types.SimpleNamespace(Image=object))
sys.modules.setdefault("replaced_rows",types.SimpleNamespace(owner_moved=lambda a,b:False))
spec = importlib.util.spec_from_file_location("staking_chains_verify", SRC)
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
    def load(self,text):
        tmp=Path(tempfile.mkdtemp()); (tmp/"graph.tsv").write_text(text); mod.HERE=tmp
        return mod.load_graph()
    def test_graph_exact(self):
        head="kind\tfunction\tcallers\tsize_or_token\n"
        e,r=self.load(head+"E\t0x10\t0x20,0x30\t\nR\t0x20\t\ttok\n")
        self.assertEqual(e,{0x10:{0x20,0x30}}); self.assertEqual(r,{0x20:"tok"})
        for bad in ("X\t0x10\t\ttok\n",
                    "E\t0x10\t0x20\t\nE\t0x10\t0x30\t\n",
                    "E\t0x10\t0x20\t\nR\t0x10\t\ttok\n",
                    "E\t0x10\t0x20,0x20\t\n",
                    "E\t-0x10\t0x20\t\n",
                    "E\t0x10\t\t\n"):
            with self.assertRaises(ValueError): self.load(head+bad)
if __name__=="__main__": unittest.main()
