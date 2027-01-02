import capstone, hashlib, json, random, subprocess


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


b=open('artifacts/node/115/hl-node','rb').read()
assert hashlib.sha256(b).hexdigest()=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
code={i.address:i for i in cs.disasm(b[0x3913a3e-4096:0x3913a72-4096],0x3913a3e)}
# Interpret only comparison and flag operations with loads supplied by the fixture.
def due(row,mutation=False):
    pc=0x3913a3e
    loads=iter(zip(row,(1,10,10)))
    while pc not in (0x3913b4e,0x3913a72):
        i=code[pc]
        pc+=i.size
        op=i.mnemonic
        if op=='mov': x,y=next(loads)
        elif op=='cmp':
            a,b=(x-1,y-1) if i.address==0x3913a43 else (x,y)
            eq=a==b
        elif op=='setg': flag=a>b
        elif op=='seta': flag=(a&0xffffffff)>(b&0xffffffff)
        elif op=='test': eq=not flag
        else:
            if {'jne':not eq,'je':eq,'ja':a>b or (mutation and eq),'jmp':True}[op]:
                pc=int(i.op_str,16)
    return pc==0x3913b4e

def expected(v,mut=0):
    reverse=[k for k in [3,1,4,2,5] if v[0]>>k&1]
    nonce=[3,1,4,2,5]
    out=[]
    gone=set()
    for o in range(4):
        live=[]
        for owner,k,*date in sorted(set(zip(*[iter(v[2:])]*5))):
            if owner!=o: continue
            if due(date,mut==1): gone.add(k)
            else: live.extend([k,*date])
        if live or mut==2: out.extend([100+o,*live])
    for k in sorted(gone,reverse=mut==3):
        for rows in [reverse,nonce]:
            if rows is nonce and bool(v[1]>>k&1)!=(mut==4): continue
            if k in rows:
                i=rows.index(k)
                rows[i]=rows[-1]
                rows.pop()
    return out+[200]+reverse+[201]+nonce

r=random.Random(3914)
cases=[[r.randrange(64),r.randrange(64)]+[x for _ in range(n) for x in
       (r.randrange(4),r.randrange(1,6),r.randrange(3),r.randrange(9,12),r.randrange(9,12))]
       for n in range(32) for _ in range(24)]
data=''.join(' '.join(map(str,v))+'\n' for v in cases)
raw=subprocess.check_output(['work/pending-probe'],input=data.encode())
results=list(map(json.loads,raw.splitlines()))
assert [expected(v) for v in cases]==results
controls=[sum(expected(v,m)!=o for v,o in zip(cases,results)) for m in range(1,5)]
assert _strict_all(controls)
print(json.dumps(dict(equal=len(results),changed=controls,raw_sha256=hashlib.sha256(raw).hexdigest())))
