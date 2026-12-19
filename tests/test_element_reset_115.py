"""Native qword checks for element_reset_115 _qword."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from element_reset_115 import _qword
CHECKS=[0]
def check(c,l):
    assert c,l; CHECKS[0]+=1
def raises(fn,l):
    try: fn()
    except ValueError: CHECKS[0]+=1
    else: raise AssertionError(l)
class EvilInt(int):
    def __and__(self, other): return 999
def main():
    check(_qword("x",5)==5,"in-width")
    check(_qword("x",(1<<64)+5)==5,"wide wraps")
    check(_qword("x",-1)==(1<<64)-1,"negative wraps")
    check(_qword("x",0)==0,"zero")
    raises(lambda:_qword("x",EvilInt(5)),"int subclass refused")
    raises(lambda:_qword("x",True),"bool refused")
    raises(lambda:_qword("x",1.0),"float refused")
    raises(lambda:_qword("x","5"),"str refused")
    raises(lambda:_qword("x",None),"None refused")
    print(f"{CHECKS[0]} checks pass")
if __name__=="__main__": main()
