"""Join statically decoded headers and iterator decisions with native Rust inputs."""
import json, runpy, struct, subprocess as sp, sys
from pathlib import Path
from collections import Counter

family = Path(__file__).resolve().parents[1]
tmp = Path(sys.argv[1]).parent
h = runpy.run_path(str(family/'tag95-headers/replay.py'))
r = runpy.run_path(str(family/'tag95-records/replay.py'))
sha = r['sha']
code = r['decode'](r['target'],show=True)
obj = tmp/'a.o'
def lines(*args):
    return sp.check_output(args,text=True).splitlines()

for name,unit in [('equal',h),('same',r)]:
    row, = [s for s in lines('objdump','-t',obj) if ' F ' in s and name in s]
    off,_,_,section,size,label = row.split()
    out = tmp/name
    sp.check_call(['objcopy','-O','binary','-j',section,obj,out])
    raw = out.read_bytes()
    if not (int(off,16)==0 and len(raw)==int(size,16)):
        raise AssertionError()
    target,va = unit['target'],unit['start']
    rel = [s for s in lines('objdump','-r','-j',section,obj) if 'R_X86' in s]
    if name=='equal':
        if not (len(rel)==1 and '4same' in rel[0] and 'PLT32' in rel[0]):
            raise AssertionError()
        if not (raw[int(rel[0].split()[0],16)-1]==0xe8):
            raise AssertionError()
    else:
        if not (len(rel)==8 and sum('unwrap_failed' in s for s in rel)==4):
            raise AssertionError()
    print(json.dumps(dict(component='l1-shared',label=label,va=hex(va),file_offset=hex(va-4096),
        target_sha256=r['digest'],target_size=len(target),target_body_sha256=sha(target),
        source_sha256=sha(Path('src/node115-slice20-equal/tag95_native.rs').read_bytes()),
        section_offset=0,size=len(raw),compiler_sha256=sha(raw),compiler_hex=raw.hex(),
        dependency=None,uses='rust-alloc and rust-core',relocations=rel,
        raw_equal=raw==target,comparison_mode='extent-mismatch',masks=[])))

def items(n):
    return [i.to_bytes(2,'big')+bytes([i%256])*18+struct.pack('<Q',i**5) for i in range(n)]

def store(image,kind,rows):
    n = len(rows)
    head = n//2 if kind==2 else 0
    packet = struct.pack('<HBB',n,kind,head)+b''.join(rows)
    if kind!=1:
        base = len(image)
        for row in rows[n-head:]+rows[:n-head]:
            image.extend(row[:20]+bytes([kind])*4+row[20:])
        return (n,base,head,n),packet
    stream = iter(rows)
    def tree(depth,parent=0,slot=0):
        node = len(image)
        image.extend(bytes(416))
        width = n if n<=11 else 5
        struct.pack_into('<Q',image,node,parent)
        struct.pack_into('<HH',image,node+316,slot,width)
        for j in range(width+1):
            if depth:
                link = tree(depth-1,node,j)
                struct.pack_into('<Q',image,node+320+8*j,link)
            if j<width:
                row = next(stream)
                struct.pack_into('<8s',image,node+8+j*8,row[20:])
                struct.pack_into('<20s',image,node+96+j*20,row[:20])
        return node
    depth = {35:1,215:2}.get(n,0)
    root = tree(depth) if n else 0
    if not (next(stream,None) is None):
        raise AssertionError()
    return (1<<63,root,depth,n),packet

def cases():
    for n in (0,1,5,11,35,215):
        a = items(n)
        for x in range(3):
            for y in range(3):
                yield x,y,a,a
                yield x,y,a,items(int(n==0))
                if not n:
                    continue
                if y!=1 and n>1:
                    yield x,y,a,a[1:]+a[:1]
                    yield x,y,a,[a[0]]*n
                for j in sorted({0,n//2,n-1}):
                    for k in (range(28) if n==1 else (2,19,20,27)):
                        b = a.copy()
                        changed = bytearray(b[j])
                        changed[k] ^= 128
                        b[j] = bytes(changed)
                        yield x,y,a,b

source,expected = bytearray(),bytearray()
seen,counts = set(),Counter()
for x,y,a,b in cases():
    image = bytearray(512)
    left,pa = store(image,x,a)
    right,pb = store(image,y,b)
    states,result = h['evaluate'](h['t'],h['start'],left+right,0,set())
    if states:
        result = r['decide'](code,states[:9],states[9:],image,seen)
        if not (result in (0,1)):
            raise AssertionError()
        _,result = h['evaluate'](h['t'],h['start'],left+right,result,set())
    if not (result == (a==b)):
        raise AssertionError()
    source.extend(pa+pb)
    expected.append(result)
    counts[x,y,result]+=1
actual = sp.check_output([tmp/'run'],input=source)
if not (actual==expected):
    raise AssertionError()
print('native',len(actual),counts,'visited',len(seen),sha(source),sha(actual))
for va in (0x4e564e3,0x4e56507):
    bad = bytearray(r['target'])
    bad[va-r['start']] ^= 1
    altered = r['decode'](bytes(bad))
    image = bytearray(512)
    a,_ = store(image,1,items(5))
    b,_ = store(image,2,items(5))
    s,_ = h['evaluate'](h['t'],h['start'],a+b,0,set())
    if not (r['decide'](altered,s[:9],s[9:],image,set())!=1):
        raise AssertionError()
    print('detected',hex(va))
