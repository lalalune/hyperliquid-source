import sys,subprocess,re,difflib
sys.path.insert(0,"tools"); import x86_115 as X
from capstone import *
binp,sym,va,n=sys.argv[1],sys.argv[2],int(sys.argv[3],16),int(sys.argv[4])
out=subprocess.run(["nm","-S","--defined-only",binp],capture_output=True,text=True).stdout
a,s=[(int(l.split()[0],16),int(l.split()[1],16)) for l in out.splitlines() if len(l.split())==4 and re.search(sym,l.split()[3])][0]
img=X.load_image(); t=bytes(img.blob[img.offset(va):img.offset(va)+n])
data=open(binp,"rb").read()
hd=subprocess.run(["objdump","-h",binp],capture_output=True,text=True).stdout
vma,sz,off=[(int(p[3],16),int(p[2],16),int(p[5],16)) for p in (l.split() for l in hd.splitlines()) if len(p)>6 and p[1]==".text"][0]
body=data[off+a-vma:off+a-vma+s]
import os; NS=os.environ.get("NS")
md=Cs(CS_ARCH_X86,CS_MODE_64)
def norm(code,base):
    r=[]
    for i in md.disasm(code,0):
        o=i.op_str
        if i.mnemonic.startswith("j") or i.mnemonic=="call":
            o=re.sub(r"^0x[0-9a-f]+$","L",o)
        o=re.sub(r"\[rip \+ 0x[0-9a-f]+\]","[rip]",o)
        o=re.sub(r"rsp \+ 0x[0-9a-f]+","rsp+S",o) if NS else o
        r.append("%04x %s %s"%(i.address,i.mnemonic,o))
    return r
x,y=norm(body,a),norm(t,va)
strip=lambda L:[q[5:] for q in L]
sm=difflib.SequenceMatcher(None,strip(x),strip(y),autojunk=False)
print("mine",s,"target",n,"ratio %.3f"%sm.ratio(),"equal-ins",sum(b[2] for b in sm.get_matching_blocks()),"of",len(y))
if len(sys.argv)>5:
    lo=int(sys.argv[5]) if sys.argv[5].isdigit() else 0
    k=0
    for tag,i1,i2,j1,j2 in sm.get_opcodes():
        if tag=="equal": continue
        k+=1
        if k<lo: continue
        if k>lo+int(sys.argv[6] if len(sys.argv)>6 else 12): break
        print("--",tag)
        for q in x[i1:i2][:8]: print("  M",q)
        for q in y[j1:j2][:8]: print("  T",q)
