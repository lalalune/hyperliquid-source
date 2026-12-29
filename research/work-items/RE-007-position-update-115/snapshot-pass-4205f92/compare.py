"""Extend the two-pass oracle with a decoded temporary tree and first-pass trace."""
from pathlib import Path
import subprocess, hashlib
import clone_model as clone
from trace import decode
loop=decode(0x4206112,0x42061db)
assert decode(0x420610d,0x4206112)[0x420610d][2]==[0x390eca0]
assert decode(0x42061db,0x42061e0)[0x42061db][2]==[0x3ce5cf0]
events=[]
def rows(image):
    copy,_=clone.snapshot(image)
    frame=len(copy)
    memory=copy+bytearray(512)
    for node,h,j,key in drain(copy):
        if not node:
            events.append(f'F {h} {j}')
            continue
        pack_into('<3Q',memory,frame+160,node,h,j)
        r=clone.propagate([],loop,0x4206112,0x42061db,memory,rsp=frame,
                          r13=frame+300,r12=frame+360,r15=1)
        k,=unpack_from('<Q',memory,r['rdx'])
        assert key==k and r['rdi']==frame+360
        events.append(f'R {node} {h} {j} {k}')
        yield k,bytes(memory[frame+296:frame+360])

def compare_streams():
    result=subprocess.run([sys.argv[1]],input=data,capture_output=True,check=True)
    actual=result.stderr.decode().splitlines()
    for a,b in [(actual,events),(result.stdout,expected)]:
        if a!=b:
            i=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
            raise AssertionError((i,a[i:i+1],b[i:i+1]))
    print(dict(bytes=len(expected),events=len(events),
               **{c:sum(e.startswith(c) for e in events) for c in 'RFWCD'},
               output=hashlib.sha256(result.stdout).hexdigest(),
               trace=hashlib.sha256(result.stderr).hexdigest()))

prior=Path(__file__).resolve().parent.parent/'tree-source-4206408/compare.py'
body=prior.read_text(encoding="utf-8")
def change(before,after):
    global body
    assert body.count(before)==1
    body=body.replace(before,after)
change('for node,h,j,key in (drain(image) if n else []):','''converted=False
        for key,position in (rows(image) if n else []):''')
change('if node and key in src:', 'if key in src:')
change('merge(key,dst[key],src.pop(key),count)', '''merge(key,position,src.pop(key),count)
                if n<limit and not converted:
                    events.append(f'D {n}')
                    converted=True
                events.append(f'W {key}')
                if wrote:
                    events.append(f'C {count}')''')
change("if result!='None':", """global wrote
    wrote=result!='None'
    if wrote:""")
change('if n<limit:',"""if n and n<limit and not converted and src:
            events.append(f'D {n}')
        if n<limit:""")
change('ph.bulk.compare(sys.argv[1],data,expected)','compare_streams()')
# Include a short tree with no shared keys, forcing a residual-only demotion.
change('(1,65,1)', '(1,65,1),(31,70,0),(31,70,1),(256,225,127)')
exec(body)
