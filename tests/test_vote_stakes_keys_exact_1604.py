import importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "research/work-items/RE-008-i3928-vote-stakes-keys/verify.py"
sys.modules.setdefault("unwind_compare_115", types.SimpleNamespace(SHA256="0"*64, Object=object))
sys.modules.setdefault("capstone", types.SimpleNamespace())
spec = importlib.util.spec_from_file_location("vote_stakes_verify", SRC)
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class FakeObj:
    def __init__(self, rows, bodies):
        self.rows=rows; self.bodies=bodies
        self.syms=[None,(0,0,1,0,3),(0,0,2,0,3)]
    def functions(self): return [(["7StrRead18deserialize_struct12L1VoteStakes"],0,0,mod.END-mod.START)]
    def section(self,sec): return {0:self.bodies,1:b"abc",2:b"def"}[sec]
    def section_name(self,sec): return ".rodata.l1v.%d"%sec
    def relocations(self,sec):
        if sec: return {}
        return {r["offset"]:(r["kind"],1 if r["offset"]<2 else 2,-4) for r in self.rows}
class T(unittest.TestCase):
    def run_extract(self, rows):
        tmp=Path(tempfile.mkdtemp()); reader=tmp/"reader"; reader.mkdir()
        bodies=bytes(mod.END-mod.START)
        (reader/"bodies.bin").write_bytes(bodies)
        (reader/"records.json").write_text(json.dumps({"relocations":rows}))
        source=tmp/"votes.rs"; source.write_text("pub struct L1VoteStakes { pub abc: u64, pub def: u64 }")
        mod.READER,mod.SOURCE=reader,source
        (tmp/"cand.o").write_bytes(b"x")
        mod.uc=types.SimpleNamespace(SHA256="0"*64,Object=lambda data:FakeObj(rows,bodies))
        return mod.extract(tmp/"cand.o")
    def rows(self):
        return [{"offset":i,"kind":2 if i<4 else 9,"addend":-4} for i in range(79)]
    def test_duplicate_offset_omits_another(self):
        blob,objects=self.run_extract(self.rows()); self.assertEqual(blob,b"abcdef")
        bad=self.rows(); bad[11]=dict(bad[10])
        with self.assertRaises(ValueError): self.run_extract(bad)
        bad=self.rows(); bad[10]=dict(bad[10],offset=10.0)
        with self.assertRaises(ValueError): self.run_extract(bad)
if __name__=="__main__": unittest.main()
