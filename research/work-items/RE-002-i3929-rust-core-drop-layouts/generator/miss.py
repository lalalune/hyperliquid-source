import sys,json,os,re
sys.path.insert(0,os.environ.get("RUST_CORE_TOOLS","tools"))
from relobj import members,demangle
T=os.environ["TMPDIR"]; d=sys.argv[1]
hits={int(k,16):v for k,v in json.load(open(d+".json")).items()}
shp={}
for l in open(T+"/fold.txt"): a,n,c=l.split()[:3]; shp[int(a,16)]=(int(n),int(c[1:-1]),l)
cls={}
for l in open(T+"/cls.tsv").read().splitlines()[1:]: f=l.split("\t"); cls[int(f[0],16)]=f[3]
hs={cls[v] for v in hits if v in cls}
src=open(d+"/drops.rs").read(); mods=re.findall(r"pub mod t([0-9a-f]+)_(\w+) \{(.*?)\n\}\n",src,re.S)
sz={}
for o in members(d):
    for k,n,b,r in o.funcs():
        m=demangle(n)
        if "drop_in_place<" in m: sz.setdefault(m.split("drop_in_place<",1)[1][:-1],len(b))
seen={}
for va,var,body in mods:
    va=int(va,16); t=re.search(r"drop_in_place::<(.*)>\);",body).group(1); q=t if not re.fullmatch(r"\[?S\d+\]?",t) else t.replace("S","drops::t%x_%s::S"%(va,var))
    seen.setdefault(va,[]).append((var,t,sz.get(q)))
for va in sorted(seen,key=lambda v:-shp[v][0]*shp[v][1]):
    ok=cls[va] in hs; n,c,l=shp[va]
    if ok and "-a" not in sys.argv:
        h=hits.get(va); 
        if h and h[0]["differs"]: print("%x %d x%d HIT differs: %s"%(va,n,c,[x["detail"][:80] for x in h[0]["resolution"] if x["outcome"]=="differs"][:2]))
        continue
    print("%x %d x%d %s"%(va,n,c,"HIT" if ok else "miss")," ".join("%s:%s"%(v,z) for v,t,z in seen[va]), seen[va][0][1][:80])
