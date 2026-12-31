import hashlib, importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "research/work-items/RE-012-i3927-owner-filter-placement/verify.py"
sys.modules.setdefault("unwind_compare_115", types.SimpleNamespace(SHA256="0"*64))
spec = importlib.util.spec_from_file_location("owner_filter_verify", SRC)
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
    def test_place_exact(self):
        body=bytes(64); f=[{"offset":0,"kind":9,"addend":-4}]
        self.assertEqual(len(mod.place(0x1000,body,f,[0x1004])),64)
        for fields,dests in ([dict(f[0],kind=2)],[0x1004]),(f,[True]),(f,[2**40]),([dict(f[0],offset=0.0)],[0x1004]):
            with self.assertRaises(ValueError): mod.place(0x1000,body,fields,dests)
    def test_inputs_negative_offset(self):
        tmp=Path(tempfile.mkdtemp()); src=tmp/"src"; here=tmp/"here"; src.mkdir(); here.mkdir()
        body=bytes(mod.END-mod.START); bodies=b"X"*16+body
        model={"address":hex(mod.START),"end":hex(mod.END),"source_offset":-len(body),
               "body_sha256":hashlib.sha256(body).hexdigest(),"fields":[]}
        (src/"records.json").write_text(json.dumps({"models":[model]}))
        (src/"bodies.bin").write_bytes(bodies); (here/"search.json").write_text("{}")
        mod.SOURCE,mod.HERE=src,here
        with self.assertRaises(ValueError): mod.inputs()
    def test_nearest_tie(self):
        tmp=Path(tempfile.mkdtemp()); shard=tmp/"research/byte-windows"; shard.mkdir(parents=True)
        rows=[]
        for start in (mod.START-16,mod.START+16):
            rows.append({"target":"node115","label":"drop x","start":start,"end":start+8,
                         "target_body_sha256":hashlib.sha256(bytes(8)).hexdigest(),
                         "source":{"body_sha256":hashlib.sha256(bytes(8)).hexdigest()}})
        (shard/"s.json").write_text(json.dumps({"windows":rows})); mod.ROOT=tmp
        img=types.SimpleNamespace(fdes={r["start"]:{"end":r["end"]} for r in rows},body=lambda a,n:bytes(n))
        with self.assertRaises(ValueError): mod.registered(img,"s.json","drop",nearest=True)
if __name__=="__main__": unittest.main()
