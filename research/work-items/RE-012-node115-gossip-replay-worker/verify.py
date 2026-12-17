"""Replay #115's fast worker on synthetic prepared pairs, without executing the ELF."""
from collections import Counter
from hashlib import sha256
import json
import sys
from replay import ADAPTER,REAL,WORKER,CACHE,CONVERT,HERE,MAX,Worker,x,require

SLOTS = {0x64e71d0:WORKER,0x64ebbc8:0x51c9cb0,0x64e76e8:CONVERT,0x64e76f0:CACHE,
         0x64e80d8:0x5a5d384,0x64e87f0:0x36abb10,0x64ebb70:0x5962770,
         0x64e0990:0x1629690,0x64e0fc0:0x162a290,0x64e1010:0x1547530,
         0x64eb2d0:0x4e09ab0,0x64ebbc0:0x51c9a70}


def freeze(name,data):
    path = HERE/name
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    require(path.read_bytes()==data,name)


def expected(initial,inputs,height=0,responses=False,closed=False,head=30,pause=False):
    cursor = cutoff = initial
    cache,results = {},[]
    for i,pair in enumerate(inputs):
        row = {}
        results.append(row)
        if pair is None:
            row['trace'] = '1'
        else:
            selector,identity,basis,flags = pair
            if cursor!=identity:
                row.update(trace='X',mismatch=[cursor,identity])
                break
            cursor = min(MAX,(basis if selector else identity)+1)
            row.update(trace='01C',cutoff=cutoff)
            convert = bool(flags) or cursor>=min(MAX,cutoff+10)
            if convert:
                height += 1
                ok = [k for k,v in enumerate(flags) if v]
                row['block'] = [cursor,cutoff,11,23,600+i,1000*i,ok]
                row['trace'] += ''.join('+' if v else '-d' for v in flags)
                row['trace'] += 'cAE'+('H' if height%11==0 else '')+'PRT'+('' if closed else 'S')
                tag = 1 if height%11==0 else 2
                row.update(replica=[height,tag],archive=0 if responses else tag)
                cutoff = cursor
            row['trace'] += 'K'
            cache[cursor] = i
            if convert and pause:
                row.update(wait=[10000000000,0])
                row['trace'] += 'W'
        row.update(cursor=[cursor,cutoff],cache=[[k,v] for k,v in sorted(cache.items())])
    return results


def scenarios():
    yield [0,[],0,False,False,0,False]
    yield [7,[None,None,None],0,True,True,1,True]
    for n in range(3):
        rows = [[n,i,i,[]] for i in range(100,121)]
        rows.insert(9,None)
        yield [100,rows,10+n,n==1,n==2,31,n==0]
    for i in range(3):
        for start in (0,100,MAX-10,MAX-3,MAX):
            for flags in ([],[0],[0,0],[1],[1,0,1,0],[0,1,0,1,1]):
                n = len(flags)+i
                first = min(MAX,start+(0 if i==0 else n))
                next_ = min(MAX,first+1)
                rows = [None,[i,start,first,flags],None,[0,next_,next_,[]],
                        [2,min(MAX,next_+1),min(MAX,next_+10),[1,0]],
                        [1,3,40,[0,1]],None]
                yield [start,rows,9+n,n%2==0,start==MAX,n%32,i==2]
    for k in (0,1,2):
        for delta in (-1,1):
            yield [20,[[k,20+delta,25,[1]]],0,True,False,30,False]
    for i in range(128):
        rows = []
        cursor = i*101
        for j in range(5):
            v = (i+11*j)%3
            basis = cursor+(0 if v==0 else (i+j)%14)
            flags = [(i>>k)&1 for k in range((i+j*5)%7)]
            rows.append([v,cursor,basis,flags])
            cursor = basis+1
        yield [i*101,rows,[0,9,10,11,20,21,109,MAX-7][i%8],
               bool(i&1),bool(i&2),i%32,bool(i&8)]


def matrix(m):
    stats,digest,kept = Counter(),sha256(),[]
    for i,case in enumerate(scenarios()):
        obs = m.case(*case)
        want = expected(*case)
        require(obs==want,f'{i} {case} {obs} {want}')
        data = (json.dumps([case,obs],separators=(',',':'))+'\n').encode()
        digest.update(data)
        if i<5 or (i<101 and i%3!=1) or i%9==0:
            kept.append(data)
            stats['rust_pairs'] += len(obs)
        stats['schedules'] += 1
        for r in obs:
            stats['pairs'] += 1
            t = r['trace']
            if t=='X':
                stats['mismatches'] += 1
            if t=='1':
                stats['tx'] += 1
            if t=='01CK':
                stats['skipped'] += 1
            for event,label in zip('KAHWS+-',('cache','apply','hash','wait','slow','retained','discarded')):
                stats[label] += t.count(event)
            if 'A' in t:
                stats['all_discarded'] += int('-' in t and '+' not in t)
                stats['full'] += int(r['archive']==0)
    stats['rust_schedules'] = len(kept)
    freeze('pairs.jsonl',b''.join(kept))
    return stats,digest.hexdigest()


def mutations(im):
    base = [100,[[0,100,100,[]],[1,101,109,[0,1]],[0,110,110,[]]],10,True,False,30,True]
    age = [100,[[1,100,109,[]]],10,False,True,30,False]
    cases = [(0x2a929ae,8,0,base),(0x5a6e3eb,0x85,0x84,base),(0x5a6e439,1,0,base),
             (0x5a6e460,16,8,base),(0x5a6e473,0x68,0x60,base),
             (0x4fad4ae,0xa2,0xa3,base),(0x4fad5dd,0xf6,0xf5,age),(0x4fad5f5,0x73,0x77,age),
             (0x4fad68a,32,24,base),(0x5a6ec69,0xa3,0xa2,base),(0x5a6f8ce,1,0,base),
             (0x5a6fd28,0x38,0x40,base),(0x5a6fda1,1,2,age),(0x5a5d79a,16,8,base),
             (0x5a6e504,0,1,base),(0x5a6e398,1,0,[100,[None],0])]
    m = Worker(im)
    results = {}
    for pc,old,new,case in cases:
        require(m.case(*case)==expected(*case),'original')
        require(m.read_code(pc,1)[0]==old,hex(pc))
        mutant = Worker(im,{pc:new})
        mutant.step_limit = 50000
        try:
            r = mutant.case(*case)
        except (x.Halt,x.EvidenceError,ValueError) as exc:
            why = str(exc)[:100]
        else:
            require(r!=expected(*case),'survived '+hex(pc))
            why = 'trace changed'
        results[hex(pc)] = [old,new,why]
    return results


def evidence(im):
    rel = im.relative()
    require(all(rel[s]==v for s,v in SLOTS.items()),'bindings')
    require(im.location(0x64b8bc8,rel)==('node/src/node.rs',367,25),'location')
    m = Worker(im)
    matrix_stats,trace_hash = matrix(m)
    fdes = {}
    for pc in sorted({*REAL,ADAPTER}):
        _,end = im.exact_fde(pc)
        fdes[hex(pc)] = dict(size=end-pc,file_offset=im.offset(pc),
                             sha256=sha256(m.read_code(pc,end-pc)).hexdigest(),
                             visited=sum(pc<=a<end for a in m.seen))
    require(all(v['visited'] for v in fdes.values()),'unvisited')
    require(sum(v['visited'] for v in fdes.values())==len(m.seen),'unbound pc')
    return dict(target_sha256=x.SHA256,fdes=fdes,slots={hex(s):hex(t) for s,t in SLOTS.items()},
                stats=matrix_stats,trace_sha256=trace_hash,controls=mutations(im),
                steps=m.steps,visited=len(m.seen))


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['trace_sha256'])
    print(result['stats'])
    print('controls',len(result['controls']),'steps',result['steps'],'visited',result['visited'])
