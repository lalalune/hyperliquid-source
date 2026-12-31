import importlib.util, shutil, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
UN=ROOT/"research/work-items/RE-002-i11364-unwind-sweep-staking-epoch-row"
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def test_bogus_args_refused():
    tmp=Path(tempfile.mkdtemp()); here=tmp/"RE-002-i11364-unwind-sweep-staking-epoch-row"; here.mkdir()
    last=tmp/"RE-002-i11364-unwind-sweep-staking-last"; last.mkdir()
    (last/"build.py").write_text("from pathlib import Path\nROOT=Path('.')\nclass UC:\n def load_target(self): return None\nuc=UC()\ndef require(ok,msg):\n assert ok,msg\ndef record(o,t,s,k): return {'a':1}\n")
    (last/"verify.py").write_text("HERE=None;SOURCES=None\nclass UC:\n def load_target(self): return None\nuc=UC()\ndef compiled(): return []\ndef table(r,t): return 'x\\n'\ndef require(ok,msg):\n assert ok,msg\ndef unwind_controls(r,t): return 0\n")
    for name in ("build.py","verify.py"):
        shutil.copy(UN/name,here/name)
    (here/"compiled.jsonl").write_text('{"a":1}\n'); (here/"results.tsv").write_text("x\n")
    old=sys.argv
    try:
        for name in ("build.py","verify.py"):
            m=load("unwind63_"+name,here/name)
            if hasattr(m,"objects"): m.objects=lambda: []
            sys.argv=[name,"--bogus"]
            try:
                m.main()
            except SystemExit:
                continue
            raise AssertionError(name+" accepted --bogus")
    finally:
        sys.argv=old
if __name__=="__main__":
    test_bogus_args_refused(); print("ok")
