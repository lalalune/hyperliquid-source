import sys
from facts import *
def show(a,b):
    f=max(x for x in END if x<=a)
    for i in ins(f):
        if a<=i.address<b:
            t=target(i); r=rip(i); print(hex(i.address),i.mnemonic,i.op_str,'  ;',(hex(t)+' '+name(t)[:60] if t else (hex(r)+(' '+str(LOC[r]) if r in LOC else '') if r else '')))
if __name__=='__main__':
    for w in sys.argv[1:]: x,y=w.split('-'); show(int(x,16),int(y,16)); print()
