"""Static encoder cleanup. LSDA reader adapted from sibling invalidation-normalizer-prefix."""
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, 'research/work-items/RE-011-node115-bridge-request-abi-emulation')
import verify as v
import x86_115 as x
from fde_extents import eh_frame_records, uleb

image = v.load_image()
rel = image.relative()
frames = {r['start']: r for r in eh_frame_records(image.blob)[1]}


def landing(base, site):
    va = frames[base]['lsda']
    off = image.offset(va)
    data = image.blob[off:off+128]
    assert data[0] == 255 and data[1] in (155, 255)
    i = 2 if data[1] == 255 else 3
    assert data[i] == 1
    size, i = uleb(data, i+1, len(data))
    end = i+size
    while i < end:
        start, i = uleb(data, i, end)
        length, i = uleb(data, i, end)
        pad, i = uleb(data, i, end)
        action, i = uleb(data, i, end)
        if start <= site-base < start+length:
            assert action == 0 and pad != 0
            print('LSDA', hex(va), data[:end].hex(), hex(site), '->', hex(base+pad))
            return base+pad
    raise AssertionError('missing cleanup')


seq, token = 0x169c190, 0x169dcc0
pad = landing(seq,0x169c216)
assert pad == 0x169c28f
assert frames[token]["lsda"] is None
print("token LSDA",frames[token]["lsda"],"diagnostic",hex(rel[0x64df520]),"free",hex(rel[v.SLOT_FREE]))
for start in [0x169e350,seq,token,0x169c7c0,0x169da90,0x169db30]:
    a,b=image.exact_fde(start)
    off=image.offset(a)
    print('FDE',hex(a),hex(b),image.blob[off:off+b-a].hex())
for a,n in [(0x47b72c,10),(0x47b6b8,8),(0x47b6d8,8)]:
    off=image.offset(a)
    print('table',hex(a),image.blob[off:off+n*4].hex())

errors={0x6408d70:'FixedPadding',0x6408d88:'DynamicPadding',0x6408da0:'LengthWord'}

class Done(Exception):
    pass

def observe(tree,patch=None):
    ids,events,stack,history,args=[],[],[],[],[]
    class Trace(v.Harness):
        def _malloc(self,m):
            super()._malloc(m)
            ids.append(m.regs[x.RAX])
            events.append(f'+{len(ids)-1}/{m.regs[x.RDI]}')

        def _free(self,m):
            events.append(f'-{ids.index(m.regs[x.RDI])}/{m.regs[x.RSI]}')

    h=Trace(image,rel,patch)
    m=h.m
    cursor=v.VEC_ADDR

    def store(p,node):
        nonlocal cursor
        tag,length,children=node
        args.extend([tag,length,len(children)])
        q=cursor
        cursor+=40*len(children)
        size=len(children) if tag>=7 else length
        h.mem.put_bytes(p,struct.pack('<5Q',tag,size,q,size,0))
        for i,c in enumerate(children):
            store(q+40*i,c)

    store(v.REQ_ADDR,tree)
    step=m.step
    exception=0x23579ace

    def trace(ins):
        if ins.va==0x169c216:
            assert ins.target==token
            stack.append(m.regs.copy())
        if ins.va==0x169c21b:
            stack.pop()
        if ins.va in (0x169de3b,0x169de48,0x169de55):
            assert m.get(ins.a,8)==rel[0x64df520]
            events.insert(0,errors[m.regs[x.RDI]])
            history.append(hex(ins.va))
        elif ins.va==0x169c2a2:
            assert ins.target==0x63f0a50 and m.regs[x.RDI]==exception
            if not stack:
                raise Done
        else:
            return step(ins)
        m.regs[:]=stack.pop()
        history.append(m.regs[x.RBP])
        m.regs[x.RAX]=exception
        return pad

    m.step=trace
    try:
        m.run(token,{x.RDI:v.OUT_ADDR,x.RSI:v.REQ_ADDR})
    except Done:
        return ' '.join(map(str,args)),history,' '.join(events)
    raise AssertionError('no failure')

leaf=(1,33,[])
prefix=[leaf,(7,0,[leaf]),(8,0,[(9,0,[leaf]),leaf]),(9,0,[(2,1,[])])]
failures=[(1,2**64-30,[]),(2,2**64-1,[]),(6,2**64-1,[]),(2,32*(2**32-1),[]),(6,32*(2**32-1),[])]
trees=[]
for j,bad in enumerate(failures):
    for tag in (7,8,9):
        for n in range(5):
            for depth in (1,2,4):
                node=bad
                for i in range(depth):
                    node=(7+(tag-7+i)%3,0,prefix[:(n+i)%5]+[node,failures[(j+1)%5]])
                trees.append((node,[(n+i)%5 for i in range(depth)]))

rows=[]
for tree,positions in trees:
    args,history,expected=observe(tree)
    assert history[1:]==positions
    assert sorted(e[1:] for e in expected.split() if e.startswith('+'))==sorted(
        e[1:] for e in expected.split() if e.startswith('-'))
    rows.append((args,expected))
    print(args,history,'=>',expected)

for va,b in [(0x169c816,4),(0x169c7fd,0),(0x169de51,0x33)]:
    changed=observe(trees[14][0],{va:b})[2]
    assert changed!=rows[14][1]
    print('mutation',hex(va),b,changed)

for exe in sys.argv[1:3]:
    out=subprocess.check_output([exe],text=True,input=''.join(a+'\n' for a,_ in rows)).splitlines()
    for i,((_,expected),result) in enumerate(zip(rows,out,strict=True)):
        assert expected==result,(i,expected,result)
        print(i,result)
    print(exe,'equal',len(out),'of',len(rows))
