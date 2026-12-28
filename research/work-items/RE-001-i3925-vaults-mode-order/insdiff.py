"""insdiff.py SYM ADDR SIZE OBJDIR [context]: size and instruction-sequence comparison of a rebuilt function with a #115 range.

Branch and call targets and RIP-relative displacements are masked; context -1 prints the summary only.
Reads the post-ThinLTO objects (those with a thin-lto-after-pm.bc beside them). Run from the repository root."""
import sys,re,glob,os,subprocess,difflib
sym,a,n,d=sys.argv[1],int(sys.argv[2],16),int(sys.argv[3]),sys.argv[4]
ctx=int(sys.argv[5]) if len(sys.argv)>5 else 2
def norm(lines):
    o=[]
    for l in lines:
        m=re.match(r"\s*([0-9a-f]+):\s+(.*)",l)
        if not m or m.group(2).startswith('R_'): continue
        s=re.sub(r"\s*#.*|\s*<[^>]*>","",m.group(2)); s=re.sub(r"\s+"," ",s).strip()
        s=re.sub(r"^(call|j\w+) [0-9a-f]+$",r"\1 X",s); s=re.sub(r"rip\+0x[0-9a-f]+","rip+X",s)
        o.append((int(m.group(1),16),s))
    return o
D=["objdump","-d","-M","intel","--no-show-raw-insn"]
t=norm(subprocess.run(D+[f"--start-address={a:#x}",f"--stop-address={a+n:#x}","artifacts/node/115/hl-node"],capture_output=True,text=True, check=True).stdout.splitlines())
best=None
for p in glob.glob(d+"/*.rcgu.o"):
    if not os.path.exists(p[:-1]+"thin-lto-after-pm.bc"): continue
    for l in subprocess.run(["readelf","-sW",p],capture_output=True,text=True, check=True).stdout.splitlines():
        f=l.split()
        if len(f)>7 and f[3]=="FUNC" and re.search(sym,f[7]):
            r=subprocess.run(D+["--disassemble="+f[7],p],capture_output=True,text=True, check=True).stdout.splitlines()
            m=norm(r)
            if not m: continue
            m=[x for x in m if x[0]-m[0][0]<int(f[2],0)]
            sm=difflib.SequenceMatcher(None,[x[1] for x in t],[x[1] for x in m],autojunk=False)
            c=(sm.ratio(),f[7],int(f[2],0),m,sm)
            if not best or c[0]>best[0]: best=c
if not best: sys.exit("no function "+sym)
r,nm,sz,m,sm=best
print(f"{nm[-60:]} target {n} B/{len(t)} mine {sz} B/{len(m)} ratio {r:.3f}")
if ctx>=0:
    for g in sm.get_grouped_opcodes(ctx):
        print("@@")
        for tag,i,j,k,l in g:
            if tag=="equal":
                for x in range(i,j): print(f"  {t[x][0]:x} {t[x][1]}")
            else:
                for x in range(i,j): print(f"- {t[x][0]:x} {t[x][1]}")
                for x in range(k,l): print(f"+ {m[x][0]-m[0][0]:x} {m[x][1]}")
