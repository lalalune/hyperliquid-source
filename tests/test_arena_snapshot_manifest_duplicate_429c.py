import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-arena-snapshot-refresh-5f07200-115/verify.py',"main","fail")

def run_arena(m,target,manifest_text,tests_out):
    data=b"\x90bin"; m.HERE="/pkt"; m.ROOT="/root"; m.BIN="work/hl-node-115.bin"
    m.DIGEST=hashlib.sha256(data).hexdigest()
    m.EXCERPTS=[("main.txt","0x1000","0x1001")]; m.SAMPLES={0x1000:"90"}
    excerpt=" 1000:\t90 \tnop\n"; frames="frame row\n"
    census="target %s\n  direct calls: (none)\n  tail jumps: (none)\n  qword hits (file offsets): (none)\n  RELATIVE slots: (none)\n"%target
    def fake_open(path,mode="r",*a,**k):
        p=str(path)
        if p.endswith("hl-node-115.bin"): return io.BytesIO(data)
        if p.endswith("artifacts.json"): return io.StringIO(json.dumps({"files":[{"path":"artifacts/node/115/hl-node","sha256":m.DIGEST}]}))
        if p.endswith("records.json"): return io.StringIO(json.dumps({"artifact_sha256":m.DIGEST,"census":{"main":{"direct_calls":[],"tail_jumps":[],"qword_hits_file_offsets":[],"relative_slots":[]}}}))
        if p.endswith("MANIFEST.sha256"): return io.StringIO(manifest_text)
        if p.endswith("main.txt"): return io.StringIO(excerpt)
        if p.endswith("frames.txt"): return io.StringIO(frames)
        if p.endswith("a.txt"): return io.BytesIO(b"a")
        raise FileNotFoundError(p)
    m.__dict__["open"]=fake_open
    def run(cmd,*a,**k):
        s=" ".join(str(c) for c in cmd)
        out=frames if "--dwarf=frames" in s else census if "census.py" in s else tests_out if "test_" in s else excerpt
        return types.SimpleNamespace(stdout=out,returncode=0,stderr="")
    m.subprocess=types.SimpleNamespace(run=run)
    return m.main()

class T(unittest.TestCase):
 def test_bug(self):
  good=hashlib.sha256(b"a").hexdigest()
  man="0"*64+"  a.txt\n"+good+"  a.txt\n"
  with self.assertRaises(SystemExit): run_arena(m,"0x5f07200",man,"0 failed\n")
 def test_ok(self):
  man=hashlib.sha256(b"a").hexdigest()+"  a.txt\n"
  self.assertEqual(run_arena(m,"0x5f07200",man,"0 failed\n"),0)
