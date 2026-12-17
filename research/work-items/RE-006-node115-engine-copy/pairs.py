"""RE-006 engine copy. Compares the second placement family of node #115
with the first, instruction by instruction, following every direct call
whose target differs. Prints one row per pair.

  python3 -B research/work-items/RE-006-node115-engine-copy/pairs.py

A pair is a 'shifted copy' when both FDE bodies decode to the same number
of instructions and every difference is (a) a direct call to another
pair, (b) a jump or RIP-relative operand, or (c) a displacement that
grows by exactly 0xb70.
"""
import re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/"tools"))
import x86_115 as x
from capstone import Cs,CS_ARCH_X86,CS_MODE_64

ROOTS=((0x58fc770,0x5900070),(0x58e0280,0x58e0fa0),(0x5905cf0,0x590da50),(0x58fe4d0,0x58fabd0))
SHIFT=0xb70


def body(im,md,f):
    s,e=im.exact_fde(f); o=im.offset(s)
    return [f"{i.mnemonic} {i.op_str}" for i in md.disasm(bytes(im.blob[o:o+e-s]),s)]


def compare(im,md,a,b):
    A,B=body(im,md,a),body(im,md,b)
    if len(A)!=len(B): return dict(kind="different length",n=(len(A),len(B)),calls=[],shifted=[],other=[])
    calls=[];shifted=set();other=[]
    for p,q in zip(A,B):
        if p==q: continue
        if p.startswith("call 0x") and q.startswith("call 0x"):
            calls.append((int(p[5:],16),int(q[5:],16))); continue
        if p.startswith("j") or "rip" in p: continue
        P,Q=re.findall(r"0x[0-9a-f]+",p),re.findall(r"0x[0-9a-f]+",q)
        if re.sub(r"0x[0-9a-f]+","N",p)!=re.sub(r"0x[0-9a-f]+","N",q) or len(P)!=len(Q):
            other.append((p,q)); continue
        for u,v in zip(P,Q):
            if u==v: continue
            if int(v,16)-int(u,16)==SHIFT: shifted.add(int(u,16))
            else: other.append((p,q))
    kind="shifted copy" if not other else "other differences"
    return dict(kind=kind,n=(len(A),len(B)),calls=calls,shifted=sorted(shifted),other=other)


def pairs(im=None):
    im=im or x.load_image(); md=Cs(CS_ARCH_X86,CS_MODE_64)
    seen={};todo=list(ROOTS)
    while todo:
        a,b=todo.pop(0)
        if (a,b) in seen: continue
        r=seen[(a,b)]=compare(im,md,a,b)
        todo+=[c for c in r["calls"] if c not in seen]
    return seen


def main():
    rows=pairs()
    for (a,b),r in sorted(rows.items()):
        extra=" ".join(f"{p!r}->{q!r}" for p,q in r["other"][:2])
        print(f"{a:#x} {b:#x} {r['kind']} insns {r['n'][0]}/{r['n'][1]} "
              f"shifted {' '.join(hex(o) for o in r['shifted']) or '-'} {extra}".rstrip())
    print("pairs",len(rows),"shifted copies",sum(r["kind"]=="shifted copy" for r in rows.values()))

if __name__=="__main__": main()
