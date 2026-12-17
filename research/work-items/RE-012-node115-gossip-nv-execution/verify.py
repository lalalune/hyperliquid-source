"""Replay #115 execution updates and query both live histories after each schedule."""
from hashlib import sha256
import json
from struct import unpack
import sys

from replay import (ARC, BUILD, FORWARD, HERE, JAILED, MAX, POLL, READ, REAL, STAKES,
                    Worker, Trees, Promote, TREE, require, x)

QUERIES = [0,2002,2003,2004,2005,2006,2300,MAX-1,MAX]
SLOTS = {0x64e74d8:BUILD, 0x64b91a0:POLL,0x64b91c0:FORWARD,0x64e1758:0x15d6ef0,
         0x64e8738:READ[0],0x64e64b0:READ[1],0x64e0518:0x5ce91b0,0x64e0b18:0x150b310}
TABLES = {0x939a84:[0x5a8241d,0x5a8215b,0x5a8214e,0x5a82102],
          0x939a94:[0x5a82120,0x5a82177,0x5a82168,0x5a82129],
          0x939aa4:[0x5a82142,0x5a82195,0x5a82186,0x5a82148]}


def freeze(name,blob):
    path = HERE/name
    if sys.argv[1:]==['--write']:
        path.write_bytes(blob)
    require(path.read_bytes()==blob,name)


def append(history,new):
    existing = dict(history)
    for k,v in new:
        existing.setdefault(k,v)
    return [[k,existing[k]] for k in sorted(existing)[-30:]]


def lookup(history,q,base):
    n = base if q<base+2000 else max(base,q-200)
    return next((v for k,v in reversed(history) if k<=n),None)


def schedules():
    empty = [[],[],0]
    yield empty,[],0,0
    yield empty,[],79,4
    yield empty,[[[],[],0]],1,1
    yield empty,[[[[3,9],[3,99]],[[5,5],[5,55]],0]],79,0
    yield [[[3,6]],[[5,12]],100],[[[[3,399],[2,11]],[[5,10],[6,7]],0],[[],[],MAX]],79,5
    yield empty,[[[[3,1],[1803,2]],[[5,2],[1805,1]],0]],0,0
    for n in (29,30,31,32,33,63,64):
        seed = [[i,1+i] for i in range(n)]
        yield [seed,seed,0],[[[],[],5]],77,2
    for n in (0,1,2,4,13,27,28,29,30,31,32,33,37,55):
        for head in (0,1,7,41,52,73,78,79):
            for phase in range(4):
                seed = [[2*i,i+1] for i in range(n)]
                end = [0,2000,MAX-1,MAX][phase]
                first = [[k,100+i] for i,k in enumerate([MAX,0,n,3,1,MAX-1,2,0,4])]
                if phase&1:
                    first.reverse()
                second = [[1804,201],[1803,202],[1805,203],[MAX-200,204],[MAX,205]]
                rows = [[first,second,end],[second,first,0],[[],[],MAX]]
                if phase&2:
                    rows[0],rows[1] = rows[1],rows[0]
                yield [seed,seed,phase],rows,head,(n+phase+head)%6


def matrix(worker):
    digest = sha256()
    vectors = []
    stats = dict(schedules=0,rows=0,pending=0,lookups=0,missing=0,overlap=0,trimmed=0)
    for i,(init,rows,head,pause) in enumerate(schedules()):
        report = worker.case(init,rows,head,pause)
        trace = 'pwp|'*(pause//2)+('pw' if pause%2 else '')
        j,s,e = init
        require(len(rows)==len(report['steps']),'update count')
        for (a,b,k),step in zip(rows,report['steps'],strict=True):
            j,s = append(j,a),append(s,b)
            trace += 'r[JS'+('=' if k>=e else '')+']d'
            e = max(e,k)
            require(step==[j,s,e],f'history merge {i}')
        require(report['end']==[j,s,e] and report['trace']==trace+'ex','release')
        stats['schedules'] += 1
        stats['rows'] += len(rows)
        stats['pending'] += pause//2
        stats['overlap'] += int(head+len(init[0])>80)
        stats['trimmed'] += int(len(init[0])>30)
        queries = []
        warnings = 7
        for q in QUERIES:
            expected = []
            for source,base in ((j,3),(s,5)):
                stats['lookups'] += 1
                if q>=max(2005,min(e+201,MAX)):
                    warnings += 1
                value = lookup(source,q,base)
                if value is None:
                    stats['missing'] += 1
                    break
                expected.append(value)
            row = worker.query(q)
            require(row==[q,expected,warnings],f'lookup {i} {row}')
            queries.append(row)
        digest.update(json.dumps([init,rows,head,pause,report,queries],separators=(',',':')).encode()+b'\n')
        if i<13 or (i-13)%32 in (0,31):
            vectors.append([init,rows,head,pause,report['steps'],queries])
    data = ''.join(json.dumps(row,separators=(',',':'))+'\n' for row in vectors).encode()
    freeze('cases.jsonl',data)
    return dict(stats=stats,sha256=digest.hexdigest(),vectors=len(vectors),vectors_sha256=sha256(data).hexdigest())


def control(worker,kind):
    if kind=='launch':
        return worker.launch(1)
    if kind=='read':
        worker.case([[],[],0],[[[[3,1],[1803,2]],[[5,3],[1805,4]],0]],79,0)
        return [worker.query(q) for q in (2003,2005)]
    if kind=='mark':
        return worker.case([[],[],20],[[[],[],19],[[],[],20],[[],[],MAX]])['trace']
    if kind=='trim':
        source = [[i,1+i] for i in range(31)]
        a,b,_ = worker.case([source,source,0],[[[],[],0]],79,0)['end']
        return [len(a),a[0],len(b),b[0]]
    if kind=='loop':
        source = [[i,1+i] for i in range(35)]
        a,b,_ = worker.case([source,source,0],[[[],[],0]],79,0)['end']
        return [len(a),a[0],len(b),b[0]]
    raise AssertionError(kind)


def mutations(im):
    table = [
        (0x5a81f5f,0x45,0x44,'launch'),(0x5a82000,0x45,0x44,'launch'),
        (0x5a823fe,0x72,0x76,'mark'),(0x5a823fe,0x72,0x73,'mark'),
        (0x5acfff1,31,32,'trim'),(0x5ad0542,31,32,'trim'),
        (0x5ad0014,30,29,'loop'),(0x5ad0564,30,29,'loop'),
        (0x595c578,0x42,0x46,'read'),(0x595e78f,0x42,0x46,'read'),
        (0x595c568,0x38,0x37,'read'),(0x595e77f,0x38,0x37,'read'),
        (0x595c42c,0x82,0x86,'read'),(0x595e649,0x82,0x86,'read'),
    ]
    changes = []
    clean = Worker(im)
    for pc,old,new,kind in table:
        require(im.blob[im.offset(pc)]==old,hex(pc))
        a = control(clean,kind)
        b = control(Worker(im,{pc:new}),kind)
        require(a!=b,hex(pc))
        changes.append([hex(pc),old,new,kind,a,b])
    return changes


def trees(worker):
    digest = sha256()
    counts = dict(occupied=0,vacant=0,promoted=0)
    initial = {i:i+1 for i in range(0,64,2)}
    for kind in 'JS':
        for k in [*range(65),MAX]:
            copies,pops,observed = worker.insert(kind,k)
            entries = initial.copy()
            token = entries.setdefault(k,900)
            require(copies==([token] if kind=='J' else [token,token+0x10000]),'source')
            require(observed==[[n,entries[n]] for n in sorted(entries)[-31:]],'tree contents')
            require(pops==len(entries)-31,'pop count')
            counts['occupied' if k in initial else 'vacant'] += 1
            digest.update(json.dumps([kind,k,copies,pops,observed],separators=(',',':')).encode()+b'\n')
        for head in (0,39,79):
            hist = [[n,n+1] for n in range(64)]
            row = [[MAX,201]]
            try:
                worker.case([hist,hist,0],[[row,[],3] if kind=='J' else [[],row,3]],head)
            except Promote:
                counts['promoted'] += 1
            else:
                raise ValueError('missing promotion')
    return dict(counts=counts,sha256=digest.hexdigest())


def evidence(im):
    rel = im.relative()
    require(all(rel[s]==v for s,v in SLOTS.items()),'bindings')
    require(im.location(0x64b91c8,rel)==('node/src/nv_stream.rs',183,93),'location')
    worker = Worker(im)
    for pc,targets in TABLES.items():
        ds = unpack('<4i',worker.read_code(pc,16))
        require(targets==[pc+i for i in ds],'jump table')
    launch = [worker.launch(i) for i in (0,1)]
    for i,entry in enumerate((POLL,FORWARD)):
        require(launch[0][i]==[None,hex(entry)] and launch[1][i][1]==hex(entry),'launch')
    out = matrix(worker)
    tree = Trees(im)
    additional = trees(tree)
    worker.seen.update(tree.seen)
    fdes = {}
    for pc in sorted({BUILD,FORWARD,*REAL,*TREE}):
        _,end = im.exact_fde(pc)
        fdes[hex(pc)] = dict(size=end-pc,file_offset=im.offset(pc),
                             sha256=sha256(worker.read_code(pc,end-pc)).hexdigest(),
                             visited=sum(pc<=a<end for a in worker.seen))
    require(all(fdes[hex(p)]['visited'] for p in REAL|TREE),'unvisited body')
    require(sum(v['visited'] for v in fdes.values())==len(worker.seen),'unbound pc')
    return dict(target_sha256=x.SHA256,fdes=fdes,slots={hex(s):hex(t) for s,t in SLOTS.items()},
                tables={hex(s):[hex(t) for t in v] for s,v in TABLES.items()},launch=launch,
                matrix=out,tree=additional,controls=mutations(im),steps=worker.steps+tree.steps,visited=len(worker.seen))


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['launch'])
    print(result['matrix'])
    print(result['tree'])
    print('controls',len(result['controls']),'steps',result['steps'],'visited',result['visited'])

