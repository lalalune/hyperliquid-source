import runpy,sys,glob,subprocess,re
h=runpy.run_path('research/work-items/RE-002-i3929-serde-content-visitor-census/census.py')
d=open('artifacts/node/115/hl-node','rb').read()
objs=[p for p in sorted(glob.glob(sys.argv[1]+'/*.rcgu.o')) if open(p,'rb').read(4)==b'\x7fELF']
todo=[]
for l in open(sys.argv[2]):
    f=l.split()
    if f and f[0].startswith('0x'): todo.append((int(f[0],16),int(f[1],16)-int(f[0],16)))
fs=[]
for p in objs:
    for names,body,rels in h['object_functions_xindex'](open(p,'rb').read()):
        fs.append((bytes(body),rels,sorted(names)[0]))
for a,n in todo:
    tb=d[a-0x1000:a-0x1000+n]; best=None
    for body,rels,name in fs:
        if abs(len(body)-n)>max(8,n*0.05): continue
        mask=set(o+i for o,_,_ in rels for i in range(4))
        m=min(len(body),n)
        eq=sum(1 for i in range(m) if i not in mask and body[i]==tb[i])
        tot=m-len([i for i in mask if i<m])
        if not best or eq>best[0]: best=(eq,tot,len(body),name)
    if best: print(hex(a),n,best[2],best[0],best[1],best[3][:120])
