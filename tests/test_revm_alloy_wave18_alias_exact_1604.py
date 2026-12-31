import hashlib, importlib.util, shutil, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "research/work-items/RE-002-node115-revm-alloy-wave18-census/census.py"
tmp = Path(tempfile.mkdtemp())
(tmp/"artifacts/node/115").mkdir(parents=True); (tmp/"artifacts/node/115/hl-node").write_bytes(b"x")
(tmp/"tools").mkdir(); (tmp/"tools/byte_progress.py").write_text("")
pkt = tmp/"research/work-items/RE-002-node115-revm-alloy-wave18-census"; pkt.mkdir(parents=True)
shutil.copy(SRC, pkt/"census.py")
for name,attrs in (("elf_index",{"sections":lambda d:[]}),("fde_extents",{"fde_extents":lambda d:None}),
                   ("byte_progress",{"compare":None,"load_registry":None}),
                   ("census_evidence",{"is_target_disassembly":None,"own_placements":None})):
    sys.modules.setdefault(name,types.SimpleNamespace(**attrs))
spec = importlib.util.spec_from_file_location("wave18_census", pkt/"census.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
    def setUp(self):
        self.mine={"id":"w1","source_body_sha256":"s"*64}
        self.reg={"id":"w1","target_body_sha256":"t"*64,"start":0,"end":4,
                  "source":{"body_sha256":"s"*64}}
    def test_alias_conflict(self):
        good={"target_sha":"t"*64,"source_sha":"s"*64}
        self.assertTrue(mod.repeats_own_window(good,self.mine,self.reg))
        for row in ({"target_body_sha256":"t"*64,"target_sha":"x"*64,"source_sha":"s"*64},
                    {"target_sha":"t"*64,"source_body_sha256":"s"*64,"source_sha":"x"*64},
                    {"target_sha":"x"*64,"source_sha":"s"*64}):
            self.assertFalse(mod.repeats_own_window(row,self.mine,self.reg),row)
    def test_follows_alias(self):
        self.assertTrue(mod.follows_own_window({"target_sha":"t"*64},self.mine,self.reg))
        self.assertFalse(mod.follows_own_window(
            {"target_body_sha256":"t"*64,"target_sha":"x"*64},self.mine,self.reg))
        placed=hashlib.sha256(b"abcd").hexdigest()
        self.assertFalse(mod.follows_own_window(
            {"target_sha":"x"*64,"placed_hex":"61626364"},self.mine,
            {**self.reg,"target_body_sha256":placed}))
if __name__=="__main__": unittest.main()
