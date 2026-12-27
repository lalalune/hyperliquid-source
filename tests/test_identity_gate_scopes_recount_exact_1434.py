import hashlib, importlib.util, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load():
    spec=importlib.util.spec_from_file_location("recount64",ROOT/"research/work-items/RE-001-node115-identity-gate-scopes/recount.py")
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def raises(fn):
    try: fn()
    except ValueError: return
    raise AssertionError("accepted")
def test_exact():
    m=load()
    raises(lambda: m.compare(b"abcdefgh",b"abcdefgh",[(100,4)]))
    raises(lambda: m.compare(b"abcdefgh",b"abcdefgh",[(2,4),(2,4)]))
    raises(lambda: m.compare(b"abcdefgh",b"abcdefgh",[(-2,4)]))
    class C:
        def read(self,path): return b"0123456789"
    w={"id":"w1","start":0,"end":2,"source":{"path":"x","offset":-2,"length":2,"body_sha256":hashlib.sha256(b"89").hexdigest()}}
    raises(lambda: m.stored(C(),w))
    raises(lambda: m.text(["a","b"],[["x\ty","z"]]))
    old=sys.argv; sys.argv=["recount.py","--check","--write"]
    try:
        try: m.main()
        except SystemExit as e:
            assert e.code==2
        else: raise AssertionError("--check --write accepted")
    finally: sys.argv=old
if __name__=="__main__":
    test_exact(); print("ok")
