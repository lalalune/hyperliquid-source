"""Static nested map destruction across both compiled populated paths."""
from pathlib import Path
import runpy

assert __debug__
old = Path(__file__).resolve().parent.parent/'history-tree-object'
d = runpy.run_path(str(old/'check.py'))
N,L,S,row,build,program,trace,sha = (d[k] for k in 'N L S row build program trace sha'.split())
built,digest = build(True)
assert (built,digest)==build(True)
print('RE-009 #115',sha(d['base']['data']),d['flags'],digest)
print(d['run']('rustc','-Vv').strip())
for a,(name,raw,rels) in built.items():
    print(hex(a),name,len(raw),sha(raw))
    if a>0x10000000:
        print(raw.hex())
    else:
        target = d['body'](a)
        print('target',hex(a+len(target)),sha(target))
        assert raw.hex() in (old/'results.log').read_text(encoding="utf-8")
        assert target.hex() in (old/'results.log').read_text(encoding="utf-8")
    for r in rels:
        print(' '.join(r))

sides = program(),program(built)
visited = set(),set()


def fixture(pair):
    # (height, root occupancy, occupancy of all non-root nodes)
    m,calls,steps = {},[],[]
    for j,(height,width,fill) in enumerate(pair):
        owner,size,parent,index = [(L,1160,352,1152),(S,1024,0,1020)][j]
        base = 0x10000000*(j+1)
        serial = 0
        start = len(steps)
        def place(h,up,edge):
            nonlocal serial
            p = base+serial*4096
            serial += 1
            n = fill if up else width
            m[p+parent] = up
            if up:
                m[p+index] = edge
            m[p+index+2] = n
            for k in range(n+1):
                if h:
                    m[p+size+8*k] = place(h-1,p,k)
                if k<n:
                    steps.append((owner,p,h,k,len(calls)))
            calls.append((p,size+96*bool(h),0))
            return p
        root = place(height,0,0)
        count = len(steps)-start
        for k in range(start,len(steps)):
            a,p,h,i,released = steps[k]
            cursor,pos = p,i+1
            if h:
                cursor,pos = m[p+size+8*pos],0
                for _ in range(h-1):
                    cursor = m[cursor+size]
            steps[k] = (a,p,h,i,cursor,0,pos,len(steps)-k-1,released)
        for k,v in enumerate((1<<63,root,height,count)):
            m[row+32*j+8*k] = v
    return m,calls,steps


def check(pair):
    m,expected,want = fixture(pair)
    paths = []
    for j,code in enumerate(sides):
        steps = []
        (reads,calls,_),seen = trace(code,j,m.copy(),steps,want)
        visited[j].update(seen)
        assert calls==expected
        assert len(steps)==len(want)
        for x,y in zip(steps,want):
            assert x==y,(x,y)
        paths.append(reads)
    assert paths[0]==paths[1]
    return len(paths[0]),len(expected),len(want),sha(repr((paths[0],expected,want)).encode())


shapes = [(0,n,0) for n in range(1,12)]
shapes += [(h,n,f) for h in (1,2) for n in (1,5,11) for f in (5,7,11)]
shapes += [(3,1,5),(3,2,6)]
for i,shape in enumerate(shapes):
    pair = shape,shapes[-1-i]
    print('pair',pair,*check(pair))
print('example',fixture(((1,1,5),(0,1,0)))[2])
for j,side in enumerate(sides):
    for a in side:
        print(j,hex(a),sorted(k for v,k in visited[j] if v==a))
    for a in L,S:
        owner = a+0x10000000 if j else a
        for op in ('dec','movzx','lea'):
            addr = a if op=='dec' else owner
            sites = [(k,args) for k,(name,args,_) in side[addr].items()
                     if name==op and (addr,k) in visited[j]]
            if op=='lea':
                sites = [(k,args) for k,args in sites if args[1][2]==8]
            assert len(sites)==(3-j if op=='movzx' else 1), (addr,op,sites)
            for k,args in sites:
                prior = args.copy()
                if op=='dec':
                    original = side[addr][k]
                    side[addr][k] = ("nop",[],original[2])
                else:
                    args[1] = (*args[1][:3],args[1][3]+1)
                try:
                    check(((2,1,5),)*2)
                except (AssertionError,KeyError):
                    print('rejected',j,hex(addr),hex(k),op)
                else:
                    raise AssertionError(k)
                finally:
                    args[:] = prior
                    if op=="dec":
                        side[addr][k] = original
