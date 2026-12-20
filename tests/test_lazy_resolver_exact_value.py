"""Exact qword value tests for tools/lazy_resolver_115.py."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import lazy_resolver_115 as model
CHECKS=[0]
def check(c,label):
    CHECKS[0]+=1
    if not c: raise AssertionError(label)
class QwordSubclass(int): pass
def resolve_value(value, skip=False):
    owner=model.fresh_owner(chain_head=1)
    def slot(_node,out):
        out["value"]=value; out["skip_cache"]=skip; out["owned"]="buf"
    chain={1:{"slot24":slot,"next":None}}
    return owner, model.resolve(owner,chain,[])
def main():
    for bad in (True, False, QwordSubclass(0x77)):
        owner,_=resolve_value(0)  # sanity shape
        try:
            resolve_value(bad)
            check(False, "non-exact value %r must raise" % (bad,))
        except ValueError:
            check(True, "non-exact value %r raises" % (bad,))
    owner,(installed,freed)=resolve_value(0x77)
    check(installed is True and owner["cb8"]==0x77, "exact int installs")
    check(freed==["buf"], "owned freed on install")
    owner,(installed,freed)=resolve_value(-1)
    check(installed is True and owner["cb8"]==model.SENTINEL, "exact -1 wraps to qword sentinel")
    owner,(installed,freed)=resolve_value(True, skip=True)
    check(installed is False and owner["cb8"]==model.SENTINEL, "skip-cache arm does not install/read value")
    check(freed==["buf"], "skip-cache arm still frees owned")
    print("all %d checks passed" % CHECKS[0])
if __name__=="__main__": main()
