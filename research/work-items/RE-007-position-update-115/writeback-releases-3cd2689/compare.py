"""Interleave three decoded cursor streams with occupied diagnostics."""
from pathlib import Path
import subprocess, hashlib, json
import clone_model as clone
from trace import decode

for site,target in [(0x3cd2689,0x3db0ea0),(0x3cd26d6,0x390eca0),
                    (0x3db0fb6,0x390eca0),(0x3db1086,0x390eca0),
                    (0x420610d,0x390eca0),(0x4206408,0x390eca0),
                    (0x42061db,0x3ce5cf0)]:
    assert decode(site,site+5)[site][2]==[target]
base=Path(__file__).resolve().parent.parent
prior=(base/'tree-source-4206408/compare.py').read_text(encoding="utf-8")
exec(prior[:prior.index('cases=hits=')])
events=[]
def frees(owner,img):
    for node,off,size,_ in drain(img):
        if not node:
            events.append(f'{owner} {off} {size}')

cases=hits=0
for n in [1,6,11,12,17,24,30,31,32,33,65,128,256]:
    for m in [1,11,12,31,32,70]:
        for overlap in ([False,True] if n>1 and m<32 else [False]):
            # Prior residual oracle requires a tree result when inserting.
            if n<32 and m<65 and not (overlap and m<n):
                continue
            count=mask
            dst={top-90+2*i:row(i) for i in range(n)}
            # Short sources convert on an initial miss, before any deletion.
            # Larger sources stay intact and drain only on the residual pass.
            keys=list(dst)[-min(n-1,m):] if overlap else []
            src={k:row(j+3) for j,k in enumerate(keys+[top-91+2*i for i in range(m-len(keys))])}
            image=build(dst,count)
            source=build(src,1234567)
            for buf in [image,source]:
                data+=pack('<Q',len(buf))+buf
            copy,_=clone.snapshot(image)
            converted=False
            first=True
            for node,h,j,key in drain(copy):
                if not node:
                    events.append(f'Snapshot {h} {j}')
                    continue
                if first and m<32:
                    assert key not in src
                    frees('Source',source)
                first=False
                if key not in src:
                    continue
                hits+=1
                at=len(expected)
                dst[key],count=merge(key,dst[key],src.pop(key),count)
                for i in range(at,len(expected),9):
                    events.append(f'Hit {key}')
                if n>=limit:
                    image=replace(image,key,dst[key])
                elif not converted:
                    frees('Destination',image)
                    converted=True
            if n<limit:
                if not converted and src:
                    frees('Destination',image)
                image=None
            else:
                pack_into('<Q',image,32,count)
            if src:
                if m>=32:
                    frees('Source',source)
                    arg=(source,[e for e in drain(source) if e[0]])
                else:
                    arg=[pack('<Q',k)+src[k] for k in sorted(src)]
                image=ph.trace(dst,arg,0,count,image)
            if image is not None and not src:
                pack_into("<Q",image,32,count)
            if image is None:
                # All short source rows shared, no insertion after conversion.
                image=pack('<4Q',n,0,n,count)+b''.join(pack('<Q',k)+v for k,v in dst.items())
            expected+=image
            cases+=1
run=subprocess.run([sys.argv[1]],input=data,capture_output=True,check=True)
actual=run.stderr.decode().splitlines()
for a,b in [(actual,events),(run.stdout,expected)]:
    if a!=b:
        i=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
        raise AssertionError((i,a[i:i+1],b[i:i+1]))
print(json.dumps(dict(cases=cases,hits=hits,bytes=len(expected),
    **{c:sum(e.startswith(c) for e in events) for c in ['Snapshot','Destination','Source','Hit']},
    output=hashlib.sha256(expected).hexdigest(),trace=hashlib.sha256(run.stderr).hexdigest())))
