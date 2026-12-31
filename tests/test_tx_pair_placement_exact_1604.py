import hashlib, importlib.util, json, struct, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "research/work-items/RE-001-i3914-tx-pair-placement-115/verify.py"
sys.modules.setdefault("unwind_compare_115", types.SimpleNamespace(SHA256="0"*64))
spec = importlib.util.spec_from_file_location("tx_pair_verify", SRC)
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
    def peer(self, refs):
        tmp = Path(tempfile.mkdtemp()); raw = bytes(32)
        (tmp/"records.json").write_text(json.dumps({"records":[{"start":0x4d99a50,"end":0x4d99a50+32,"relocations":refs}]}))
        (tmp/"windows.json").write_text(json.dumps({"windows":[{"start":0x4d99a50,"target_body_sha256":hashlib.sha256(raw).hexdigest()}]}))
        mod.PEER = tmp
        return types.SimpleNamespace(fdes={0x4d99a50:{"end":0x4d99a50+32}}, body=lambda a,n: raw)
    def test_peer_exact(self):
        good=[{"kind":2,"offset":0,"addend":-4,"width":4,"symbol":"a"}]
        self.assertEqual(mod.punctuation(self.peer(good)), {"a":0x4d99a54})
        for refs in ([dict(good[0],offset=-4)], [dict(good[0],offset=30)],
                     [good[0],dict(good[0],offset=4)], [dict(good[0],width=4.0)]):
            with self.assertRaises(ValueError): mod.punctuation(self.peer(refs))
    def test_link_exact(self):
        raw=bytes(mod.END-mod.START)
        fields=[(i*8,2,-4,"s%d"%i) for i in range(23)]
        out,log=mod.link(raw,fields,lambda k,n:(mod.START,"x"))
        self.assertEqual(len(log),23)
        for bad in ([(0,2.0,-4,"s")]+fields[1:], fields):
            dest=(lambda k,n:(True,"x")) if bad is fields else (lambda k,n:(mod.START,"x"))
            with self.assertRaises(ValueError): mod.link(raw,bad,dest)
        with self.assertRaises(ValueError):
            mod.link(raw,fields,lambda k,n:(mod.START+2**33,"x"))
if __name__=="__main__": unittest.main()
