import sys,struct,subprocess,hashlib
from pathlib import Path
from capstone import *
md=Cs(CS_ARCH_X86,CS_MODE_64)
def norm(code,base):
    out=[]
    for i in md.disasm(code,base):
        s=i.mnemonic+" "+i.op_str
        if "rip" in i.op_str: s=i.mnemonic+" RIP"
        if i.mnemonic.startswith("j") or i.mnemonic=="call": s=i.mnemonic+" "+(hex(int(i.op_str,16)-base) if i.op_str.startswith("0x") else i.op_str)
        out.append(s)
    return out
def rd(path,s,n):
    f=open(path,"rb")
    h=f.read(64); phoff=struct.unpack_from("<Q",h,32)[0]; phn=struct.unpack_from("<H",h,56)[0]
    f.seek(phoff); ph=f.read(56*phn)
    for i in range(phn):
        t,fl,o,va,pa,fs,ms,al=struct.unpack_from("<IIQQQQQQ",ph,56*i)
        if t==1 and va<=s<va+fs: f.seek(o+s-va); return f.read(n)
so=sys.argv[1]; T=int(sys.argv[2],16); N=int(sys.argv[3])
NODE=Path(__file__).resolve().parents[4]/"artifacts/node/115/hl-node"
assert hashlib.sha256(NODE.read_bytes()).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "wrong target"
tn=norm(rd(str(NODE),T,N),T)
syms=subprocess.run(["nm","-S",so],capture_output=True,text=True).stdout.split("\n")
data=open(so,"rb").read()
for l in syms:
    p=l.split()
    if len(p)==4 and p[3] in sys.argv[4:]:
        a=int(p[0],16); n=int(p[1],16)
        sn=norm(rd(so,a,n),a)
        div=next((k for k,(x,y) in enumerate(zip(sn,tn)) if x!=y), min(len(sn),len(tn)))
        print(p[3],"len",n,"vs",N,"insn",len(sn),len(tn),"first-diff",div, sn[div:div+2], tn[div:div+2])
if "--diff" in sys.argv:
    import difflib
    for l in syms:
        p=l.split()
        if len(p)==4 and p[3]==sys.argv[4]:
            a=int(p[0],16); n=int(p[1],16)
            for d in difflib.unified_diff(norm(rd(so,a,n),a),tn,lineterm="",n=1): print(d)
