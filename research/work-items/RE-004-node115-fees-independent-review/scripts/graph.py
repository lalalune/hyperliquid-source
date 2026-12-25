"""Decode all of .text once (llvm-objdump) and record per FDE its direct calls/jumps out and its RIP-relative targets."""
import subprocess,re,pickle,bisect,sys
from multiprocessing import Pool
from elfown import *
E=Elf(); F=[f for f in E.fdes() if E.where(f[0])=='.text']; ST=[f[0] for f in F]
def work(r):
    i,j=r; p=subprocess.Popen(['llvm-objdump','-d','--no-show-raw-insn','--no-leading-addr' if 0 else '--x86-asm-syntax=intel','--section=.text',f'--start-address={ST[i]:#x}',f'--stop-address={(ST[j] if j<len(ST) else F[-1][1]):#x}',P],stdout=subprocess.PIPE,text=True)
    out={}; k=i
    rx=re.compile(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$'); rip=re.compile(r'\[rip [+-] 0x[0-9a-f]+\].*?# 0x([0-9a-f]+)'); tgt=re.compile(r'^0x([0-9a-f]+)')
    for l in p.stdout:
        m=rx.match(l)
        if not m: continue
        a=int(m[1],16)
        while k+1<len(ST) and ST[k+1]<=a: k+=1
        op,arg=m[2],m[3]
        if op[0]=='j' or op=='call':
            t=tgt.match(arg)
            if t:
                t=int(t[1],16)
                if op=='call' or not F[k][0]<=t<F[k][1]: out.setdefault(k,[]).append((a,op,t))
                continue
        t=rip.search(arg)
        if t: out.setdefault(k,[]).append((a,'R'+op,int(t[1],16)))
    p.wait(); return out
if __name__=='__main__':
    n=len(ST); st=1500; G={}
    with Pool(8) as p:
        for o in p.imap_unordered(work,[(i,min(i+st,n)) for i in range(0,n,st)]): G.update(o)
    pickle.dump((F,G),open('work/r/graph.pkl','wb')); print(n,len(G),sum(map(len,G.values())))
