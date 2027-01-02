"""Compare native deallocation events and the Rust image API with #115 instructions."""
from pathlib import Path
import json, runpy, struct, subprocess, sys

tmp = Path(sys.argv[1]).parent
prior = runpy.run_path(str(Path(__file__).resolve().parents[1]/'tag95-cleanup/replay.py'))
result, code, sha = (prior[k] for k in ('result','code','sha'))

def fixture(n,kind,change):
    image = bytearray(512)
    names = {}
    def row(i,flip=False):
        return i.to_bytes(4,'big')+bytes(16),struct.pack('<Q',(91+i)^flip)
    def queue(size,head,left):
        start = len(image)
        for i in [*range(size-head,size),*range(size-head)]:
            key,value = row(i,left and i==change)
            image.extend(key+bytes(4)+value)
        if not left:
            names[start] = 0
        return size,start,head,size
    left = queue(n+int(change>n),0,True)
    if kind!=1:
        right = queue(n,n//2 if kind==2 else 0,False)
    else:
        index = iter(range(n))
        def build(h,parent,slot):
            base = len(image)
            image.extend(bytes(416))
            width = n if n<=11 else 6
            struct.pack_into('<Q',image,base,parent)
            struct.pack_into('<HH',image,base+316,slot,width)
            for j in range(width+1):
                if h:
                    child = build(h-1,base,j)
                    struct.pack_into('<Q',image,base+320+j*8,child)
                if j<width:
                    i = next(index)
                    names.setdefault(base,i)
                    k,v = row(i)
                    image[base+96+20*j:base+116+20*j] = k
                    image[base+8+8*j:base+16+8*j] = v
            return base
        height = {48:1,342:2}.get(n,0)
        right = (1<<63,build(height,0,0) if n else 0,height,n)
        if not (next(index,None) is None):
            raise AssertionError()
    if not (len(image)<50000):
        raise AssertionError()
    return (left,right,image),names

def normalize(trace,names):
    status,*args = trace
    if not (status in (0,1) and len(args)%3==0 and all(x==0 for x in args[2::3])):
        raise AssertionError()
    return [(names[a],b) for a,b in zip(args[::3],args[1::3],strict=True)]

cases = [(n,k,j) for n in [0,1,6,11,48,342] for k in range(3)
         for j in sorted({n,n+1,0,n//2,max(0,n-1)})]
observed = (tmp/'a.txt').read_text().splitlines()
blob = bytearray()
expected = []
early = late = kept = 0
for case,line in zip(cases,observed,strict=True):
    n,k,j,ok,count,*events = map(int,line.split())
    if not ((n,k,j)==case):
        raise AssertionError()
    row,names = fixture(*case)
    left,right,image = row
    blob.extend(struct.pack('<9Q',len(image),*left,*right)+image)
    trace = result(row,code)
    expected.append(trace)
    if not (trace[0]==ok):
        raise AssertionError()
    native = list(zip(events[::2],events[1::2],strict=True))
    immediate = normalize(trace,names)
    if not (count==len(immediate) and native[:count]==immediate):
        raise AssertionError((case,native,immediate))
    # On success only the fixture drops the retained value. Compare that
    # separate phase to forced mismatch of the identical right image.
    after = normalize(result(((2**63+1,0,0,0),right,image),code),names) if ok else []
    if not (native[count:]==after and len(native)==len(names)-(n==0 and k!=1)):
        raise AssertionError()
    early += count
    late += len(after)
    kept += ok
    print('native',line)
    if case==(342,1,341):
        if not (immediate[0][1]==immediate[1][1]):
            raise AssertionError()
        if not ([immediate[1],immediate[0],*immediate[2:]]!=native):
            raise AssertionError()
        print('detected equal-size node swap',immediate[:2])
    if case==(48,1,48):
        if not (native and count==0):
            raise AssertionError()
        if not (native!=immediate):
            raise AssertionError()
        print('detected premature release',len(native))
    if case==(11,2,10):
        if not (immediate==[(0,352)]):
            raise AssertionError()
        altered = ((2**63+1,0,0,0),(12,*right[1:]),image+bytes(32))
        if not (normalize(result(altered,code),names)!=native):
            raise AssertionError()
        print('detected changed queue capacity')
actual = subprocess.check_output([tmp/'join'],input=blob)
if not ([list(map(int,line.split())) for line in actual.splitlines()]==expected):
    raise AssertionError()
print(json.dumps(dict(cases=len(cases),retained=kept,immediate=early,fixture_drop=late,
    image_sha256=sha(blob),result_sha256=sha(actual),native_sha256=sha((tmp/'a.txt').read_bytes()),
    target_sha256=sha(prior['caller']['data']))))
