from pathlib import Path
import hashlib,json,subprocess

vectors=Path('research/work-items/RE-010-node115-nonce-ring-persistent-vectors')
def run(m):
    lines=[]
    expected=[]
    attempts=accepted=0
    for line in (vectors/'sequences.tsv').read_text().splitlines()[1:]:
        f=line.split()
        if f[0]=='S':
            base,step=[int(x,16) for x in f[3:5]]
            lines.append('S '+' '.join(str(base+i*step+i*7919%step) for i in range(int(f[5]))))
        elif f[0]=='R':
            lines.append('R')
        else:
            assert f[0]=='A'
            packed=int(f[5],16)
            addr,nonce=int(f[3]),int(f[4],16)
            lines.append(f"A {19 if m==1 else addr} {nonce^(m==2)} {packed+16*(m==3)} {f[6]} {f[7]}")
            tag,a,b=map(lambda s:int(s,16),f[8:11])
            attempts+=1
            if tag==418:
                accepted+=1
                a=b=0
            elif tag==205:
                b=0
            expected.append([tag,a,b,attempts,accepted,int(f[11]),int(f[13],16)])
    raw=subprocess.check_output(['work/nonce-probe',vectors/'addresses.tsv'],input=('\n'.join(lines)+'\n').encode())
    assert len(raw.splitlines())==len(expected)==2710
    changed=0
    for line,want in zip(raw.splitlines(),expected):
        result=list(map(int,line.split()))
        ring=result[5:]
        h=0xcbf29ce484222325
        for x in ring:
            for byte in x.to_bytes(8,'little'):
                h=((h^byte)*1099511628211)&((1<<64)-1)
        got=result[:5]+[len(ring),h]
        if not m: assert got==want,(got,want)
        changed+=got!=want
    return changed,hashlib.sha256(raw).hexdigest()

baseline,digest=run(0)
controls=[run(i)[0] for i in range(1,4)]
assert all(controls)
print(json.dumps(dict(compared=2710,differences=baseline,changed=controls,raw_sha256=digest), sort_keys=True))
