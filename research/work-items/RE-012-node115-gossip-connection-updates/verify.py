"""Compare #115's relay to a value model, retain sequences for Rust integration."""
from calendar import isleap
from collections import Counter
from fractions import Fraction
from hashlib import sha256
import json
import sys

from replay import (HERE, MAX, NIL, REAL, RELAY, Relay, keccak256, require, x)

SLOTS = {0x64e0990:0x1629690,0x64ebba0:0x4fba210,0x64e0148:0x5cda910,
         0x64e0150:0x5cdad40,0x64ecb70:0x5cda380,0x64e0f70:0x15ed960,
         0x64e1890:0x63efe40,0x64e0f78:0x162a9a0,0x64e0aa0:0x16290d0,
         0x64df480:0x6355830,0x64df4a0:0x635de30,0x64e61f0:0x5bc3d60,
         0x64e4cb8:0x5a8e7c0,0x64e0b18:0x150b310}
NS = 10**9


def freeze(name,data):
    path = HERE/name
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    require(path.read_bytes()==data,name)


def line(data):
    return (json.dumps(data,separators=(',',':'))+'\n').encode()


def advance(now,seconds):
    year,day,s,ns = now
    delta = min(NIL-1,round(Fraction(seconds)*NS))
    if ns>=NS:
        if delta+ns<2*NS:
            return [year,day,s,ns+delta]
        ns -= NS
    carry,ns = divmod(ns+delta,NS)
    extra,s = divmod(s+carry,86400)
    day += extra
    while day>365+isleap(year):
        day -= 365+isleap(year)
        year += 1
    return [year,day,s,ns] if year<=262142 else [262142,365,86399,NS-1]


def expected(mode,tx,hashes,peers,force,local,order,ranks,ms,sample,draws,error=False,**kwargs):
    block = tx is None
    events = ('NFBCR' if block else 'NFCR')+'!'*error+('' if block else 'HD')
    found = local is not None and local in order
    enabled = found or force
    candidates = [p for p in peers if p[2]==mode]
    drawn = 0
    for span in range(len(candidates),1,-1):
        while True:
            high,low = divmod(draws[drawn]*span,1<<32)
            drawn += 1
            if low<span<<(32-span.bit_length()):
                break
        candidates[high],candidates[span-1] = candidates[span-1],candidates[high]
    attempts,sent,removed,delays = [],[],[],[]
    live = {id_:fifo[:] for id_,_,_,_,fifo,_ in peers}
    for id_,ip,group,limit,fifo,closed in candidates:
        attempts.append(id_)
        if not block:
            h = keccak256(bytes.fromhex(tx)).hex()
            if h not in fifo:
                live[id_].append(h)
            live[id_] = live[id_][max(0,len(live[id_])-limit):]
        bare = int(bool(mode) and block and set(hashes)<=set(fifo))
        due = list(sample)
        if enabled:
            rank = dict(ranks).get(ip,order.index(ip) if ip in order else len(order))
            seconds = (float(ms)*0.001)*float(rank)
            delays.append(x.to_bits(seconds))
            due = advance(sample,seconds)
        if closed:
            del live[id_]
            removed.append(id_)
        else:
            sent.append([id_,bare,due])
    return dict(events=events,local=int(found),enabled=enabled,drawn=drawn,attempts=attempts,
                sent=sent,removed=removed,live=[[k,v] for k,v in live.items()],delays=delays)


A,B,C,D = 0x010002ff,0x01000300,0x0a010203,0xfe000002
TX = [bytes((13*i+5)%256 for i in range(n)).hex() for n in (0,1,4,17,135,136,137,273)]
KEYS = [keccak256(bytes.fromhex(v)).hex() for v in TX]
DATES = [[2024,60,86399,NS-1],[2024,366,86399,999500000],[1969,365,86399,1500000000],
         [262142,365,86399,900000000],[-11,92,100,1],[2000,1,0,0]]
ORDERS = [[],[None,B,None,A,B],[None,A,D],[C,None,D,None,B],[B,C,D,A],[None]]
DRAWS = [0xffffffff,0x7fffffff,0x80000000,0x55555555,0x33333333,0,3,0,0]


def settings(n):
    rank = [0,1,2,3,6,25565,MAX,MAX-1][n%8]
    ms = [0,1,25,100,250,174796695,MAX,1000,999,3600000,13][n%11]
    return dict(force=bool(n%3),local=[None,B,A,D,A,None][n%6],order=ORDERS[n%6],
                ranks=[[],[[A,rank]],[[C,rank],[B,1],[A,2]],[[D,rank],[A,0]]][n%4],
                ms=ms,sample=DATES[(n//2)%6],head=[0,1,8,9,117,118,119][n%7],
                index=[0,1,16,30,31,32,63,96][n%8],error=n%7==3,
                draws=DRAWS[n%6:])


def check(m,case):
    obs = m.case(**case)
    want = expected(**case)
    require(obs==want,f'{case} observed {obs} expected {want}')
    return obs


def scenarios(m,stats,digest):
    # Feed actual retained FIFO contents into the next invocation. Rust
    # starts with the same fresh connections and supplies its own histories.
    rows = []
    for n in range(32):
        peers = [[0,A,1,0],[1,B,0,0],[10,C,1,1],[17,B,1,2],[257,D,0,3],[MAX,A,1,4]]
        if n<7:
            peers = peers[:n]
        if n%4==3:
            peers = [[i,p,g,4-limit] for i,p,g,limit in peers]
        cases = []
        live = {p[0]:[] for p in peers}
        steps = [None,0,1,0,None,2,None,None,3,4,None,5,6,7,None,None]
        requests = iter([[],[0,1],[1,2],[0],[2,3,4],[7,7],[6,7,0]])
        for i,v in enumerate(steps):
            hashes = [] if v is not None else [KEYS[j] for j in next(requests)]
            tx = None if v is None else TX[v]
            kind = (n+i)%3
            closed = [p[0] for j,p in enumerate(peers) if (n+j*5+i)%21==19 and i>4]
            if n==31 and i==10:
                closed = list(live)
            phases = []
            for mode in ([0,1] if v is None else [1]):
                cfg = settings(27*n+i*2+mode)
                before = [[id_,ip,g,limit,live[id_],id_ in closed]
                          for id_,ip,g,limit in peers if id_ in live]
                case = dict(mode=mode,tx=tx,hashes=hashes,peers=before,attached=kind!=0,**cfg)
                r = check(m,case)
                digest.update(line([case,r]))
                live = dict(r['live'])
                phases.append([cfg['sample'],cfg['force'],cfg['local'],cfg['order'],cfg['ranks'],
                               cfg['ms'],cfg['draws'][:r['drawn']],r['attempts'],r['sent'],r['removed']])
                stats['callbacks'] += 1
                stats['attempts'] += len(r['attempts'])
                stats['removed'] += len(r['removed'])
                stats['rejected_draws'] += r['drawn']-max(0,len(r['attempts'])-1)
                stats['enabled'] += int(r['enabled'])
                stats['tx_hashes'] += int(tx is not None)
                for _,tag,due in r['sent']:
                    stats['bare' if tag else 'full'] += 1
                    stats['saturated'] += int(due==[262142,365,86399,NS-1])
            cases.append([tx,hashes,kind,closed,phases])
        rows.append(line([peers,cases,sorted(live)]))
        stats['messages'] += len(cases)
        stats['scenarios'] += 1
    freeze('cases.jsonl',b''.join(rows))


def boundaries(m,digest,stats):
    from replay import DigestTree, RankTree
    digest_tree,rank_tree = DigestTree(m.image),RankTree(m.image)
    for n in [64,99,100,101]:
        vals = [(2*k+2).to_bytes(32,'big').hex() for k in range(n)]
        for k in [0,1,2,3,n-1,n,2*n,2*n+1,2*n+2]:
            needle = k.to_bytes(32,'big').hex()
            for hashes in [[needle],[vals[-1],needle],[vals[0],vals[n//2],needle]]:
                case = dict(mode=1,tx=None,hashes=hashes,peers=[[1,B,1,n,vals,False]],**settings(k))
                a = check(m,case)
                b = check(digest_tree,case)
                require(a==b,'alternate key storage')
                copied = needle not in vals and n>=100
                for worker in (m,digest_tree):
                    scratch = any(size==32*len(hashes) and
                                  worker.raw(addr,size)==bytes.fromhex(''.join(hashes))
                                  for addr,size in worker.frees)
                    require(scratch==copied,'scratch copy threshold')
                digest.update(line([n,hashes,a['sent']]))
                stats['tree_lookups'] += 1
                stats['scratch_copies'] += int(copied)
    for j,ms in enumerate([0,1,25,174796695,MAX]):
        for rank in (0,1,2,25565,2**32,MAX):
            for addr in (A,B,C,D):
                cfg = settings(j)
                cfg.update(ranks=[[A,rank],[C,rank],[D,0]],ms=ms,force=True)
                case = dict(mode=0,tx=None,hashes=[],peers=[[MAX,addr,0,0,[],False]],**cfg)
                a = check(m,case)
                b = check(rank_tree,case)
                require(a==b,'alternate rank storage')
                digest.update(line([case,a]))
                stats['tree_ranks'] += 1
    for n in (0,1,2,4,7,8,16,24,32,48,67,128,135,136,137,145,270,271,272,273,432):
        tx = bytes(i%256 for i in range(n)).hex()
        case = dict(mode=1,tx=tx,hashes=[],peers=[[0,A,1,3,[KEYS[1],KEYS[2],KEYS[3]],False]],**settings(n))
        a = check(m,case)
        digest.update(line([case,a]))
        stats['digest_boundaries'] += 1
    for t in (digest_tree,rank_tree):
        m.seen.update(t.seen)
        m.steps += t.steps


def mutations(im):
    cfg = settings(3)
    cfg.update(ranks=[[A,27]],order=[None,D,B,B],ms=25,draws=DRAWS)
    peers = [[0,A,1,2,[KEYS[0]],False],[1,B,1,1,[KEYS[1]],False],[3,C,1,0,[],True]]
    block = dict(mode=1,tx=None,hashes=[KEYS[0]],peers=peers,**cfg)
    txn = dict(block,tx=TX[1],hashes=[])
    default = dict(block,mode=0,force=True,peers=[[0,A,0,2,[KEYS[0]],False]])
    controls = [
        (0x4fba231,0,1,block), (0x5a6320d,1,0,block), (0x5a6323c,1,0,block),
        (0x4fbb7a0,1,0,block),(0x4fbb79b,0x75,0x74,dict(block,local=A)),
        (0x5a633e6,1,6,txn),(0x5a6341d,32,31,txn),
        (0x5b74b2f,0x75,0x74,block),(0x5b74bd1,0x75,0x74,block),
        (0x5a8a694,0x83,0x82,block),(0x5a6367b,0x84,0x85,default),
        (0x5a637f8,0x75,0x74,block),(0x5a63ac6,0x95,0x94,block),
        (0x5a63ae8,40,32,block),(0x5a63b41,0x59,0x58,block),
        (0x5a63cb1,1,2,block),(0x5a63cc5,2,4,block),(0x57e690c,0x76,0x77,txn)]
    m = Relay(im)
    for case in [block,txn,default,dict(block,local=A)]:
        check(m,case)
    results = {}
    for pc,old,new,case in controls:
        require(m.read_code(pc,1)[0]==old,hex(pc))
        mutant = Relay(im,{pc:new})
        mutant.step_limit = 50000
        try:
            result = mutant.case(**case)
        except (x.Halt,ValueError,x.EvidenceError) as exc:
            failure = str(exc)[:130]
        else:
            changed = [k for k,v in expected(**case).items() if result[k]!=v]
            require(changed,'surviving control '+hex(pc))
            failure = ','.join(changed)
        results[hex(pc)] = [old,new,failure]
    return results


def evidence(im):
    rel = im.relative()
    require(all(rel[s]==v for s,v in SLOTS.items()),'slots')
    for loc,line_,col in [(0x64b8648,164,52),(0x64b8660,167,58)]:
        require(im.location(loc,rel)==('node/src/connections.rs',line_,col),'source')
    m = Relay(im)
    for pc,operand in [(0x5a6e39c,'ba01000000'),(0x5a6e42d,'31d2'),(0x5a6e43d,'ba01000000')]:
        width = len(operand)//2
        require(m.read_code(pc-width,width).hex()==operand,'mode')
        row = x.decode(m.read_code,pc)
        require(row.op=='call' and row.target==RELAY,'callback')
    stats,digest = Counter(),sha256()
    scenarios(m,stats,digest)
    boundaries(m,digest,stats)
    fdes = {}
    for pc in sorted({*REAL,0x5a6e1e0}):
        _,end = im.exact_fde(pc)
        fdes[hex(pc)] = dict(size=end-pc,file_offset=im.offset(pc),
                             sha256=sha256(m.read_code(pc,end-pc)).hexdigest(),
                             visited=sum(pc<=a<end for a in m.seen))
    require(all(fdes[hex(p)]['visited'] for p in REAL),'unvisited body')
    require(sum(v['visited'] for v in fdes.values())==len(m.seen),'unbound pc')
    return dict(target_sha256=x.SHA256,fdes=fdes,slots={hex(s):hex(t) for s,t in SLOTS.items()},
                stats=stats,trace_sha256=digest.hexdigest(),controls=mutations(im),steps=m.steps,visited=len(m.seen))


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['trace_sha256'])
    print(result['stats'])
    print('controls',len(result['controls']),'steps',result['steps'],'visited',result['visited'])
