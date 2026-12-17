"""Subscriber decisions, output ownership and one-byte instruction controls."""
from calendar import isleap
from collections import Counter
from hashlib import sha256
from random import Random
import json
import sys

from send import Subscribers, HERE, FIRST, STOP, x, require

DATES = [[2024,60,86399,999999999],[2024,366,86399,930000000],
         [1969,365,86399,1930000000],[1969,365,86399,1929999999],
         [262142,365,86399,930000000],[262142,365,86399,929999999],
         [-11,92,100,1],[2000,1,0,0],[1900,59,86399,938271011],[-262143,1,0,0]]
SLOTS = {0x64e0990:0x1629690,0x64eb2d0:0x4e09ab0,0x64e0f78:0x162a9a0,
         0x64e0aa0:0x16290d0,0x64e61f0:0x5bc3d60,0x64e4cb8:0x5a8e7c0,
         0x64df480:0x6355830,0x64df4a0:0x635de30,0x64e4d08:0x2eabb50}


def advance(stamp):
    y,d,s,n = stamp
    limit = 2_000_000_000 if n>=1_000_000_000 else 1_000_000_000
    n += 70_000_000
    if n>=limit:
        n -= limit
        s += 1
    if s==86400:
        s = 0
        d += 1
        if d>365+isleap(y):
            if y==262142:
                return [y,365,86399,999999999]
            d = 1
            y += 1
    return [y,d,s,n]


def expected(peers,sample,draws,head,index):
    selected = [p for p in peers if not p[1]]
    drawn = 0
    for span in range(len(selected),1,-1):
        while True:
            high,low = divmod(draws[drawn]*span,1<<32)
            drawn += 1
            if low < span<<(32-span.bit_length()):
                break
        selected[high],selected[span-1] = selected[span-1],selected[high]
    removed = [p for p,_,closed in selected if closed]
    return dict(events='NP',attempts=[p for p,_,_ in selected],
                sent=[[p,advance(sample)] for p,_,closed in selected if not closed],
                removed=removed,live=[p for p,_,_ in peers if p not in removed],drawn=drawn)


def cases():
    rng = Random(5757)
    for i in range(360):
        n = i%9
        peers = [[j*10+3,0 if i<72 else rng.randrange(2),
                  i<27 or i>=72 and rng.randrange(5)<2] for j in range(n)]
        draws = [rng.getrandbits(32) for _ in range(24)]+[0]*8
        yield [peers,DATES[i%len(DATES)],draws,i%10,[0,1,11,16,30,31,32,63,96,127][i%10]]


def freeze(name,data):
    path = HERE/name
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    require(path.read_bytes()==data,name)


def controls(im):
    out = {}
    import capstone as cs
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail = True
    case = [[[10,0,False],[11,1,False],[12,0,True],[13,0,False]],
            [2024,60,86399,950000000],[0]*8,9,31]
    for pc in (0x5a6ef16,0x5a6f19b):
        op = next(md.disasm(im.blob[im.offset(pc):im.offset(pc)+16],pc))
        raw = bytearray(op.bytes)
        raw[op.imm_offset] ^= 1
        run = Subscribers(im,{pc+op.imm_offset:raw[op.imm_offset]})
        result = run.send(*case)
        require(result!=expected(*case),'mutation')
        out[hex(pc)] = dict(raw=raw.hex(),changed=result)
    return dict(case=case,reference=expected(*case),observations=out)


def evidence(im):
    import capstone as cs
    rel = im.relative()
    require(all(rel[s]==v for s,v in SLOTS.items()),'slots')
    m = Subscribers(im)
    stats,lines = Counter(),[]
    for i,c in enumerate(cases()):
        try:
            result = m.send(*c)
            require(result==expected(*c),f'{result} vs {expected(*c)}')
        except Exception:
            print('case',i,hex(m.last),m.attempts,m.removed)
            raise
        stats.update(cases=1,empty=int(not result['attempts']),attempts=len(result['attempts']),
                     sent=len(result['sent']),removed=len(result['removed']),
                     rejected_draws=result['drawn']-max(0,len(result['attempts'])-1))
        lines.append(json.dumps([c,result],separators=(',',':'))+'\n')
    raw = ''.join(lines).encode()
    freeze('subscribers.jsonl',raw)
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    fdes,ops = {},{}
    owners = {im.fde(pc)[0] for pc in m.seen}
    for start in sorted(owners | {0x4e09ab0,0x4d6d890,0x4d6d450}):
        _,end = im.exact_fde(start)
        blob = m.read_code(start,end-start)
        decoded = list(md.disasm(blob,start))
        require(sum(op.size for op in decoded)==len(blob),'decode extent')
        for op in decoded:
            if op.address in m.seen:
                require(m.cache[op.address].size==op.size,'instruction boundary')
            if op.address in m.seen or start not in owners:
                ops[hex(op.address)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str,op.address in m.seen]
        fdes[hex(start)] = dict(end=hex(end),file=im.offset(start),sha256=sha256(blob).hexdigest(),
                               visited=sum(start<=a<end for a in m.seen))
    require(sum(op[2] for op in ops.values())==len(m.seen),'visited pc')
    for pc,value in [(0x459e7c,b'Hash'),(0x459ff0,b'Full')]:
        require(im.blob[im.offset(pc):im.offset(pc)+4]==value,'variant')
    return dict(target=x.SHA256,capstone=cs.__version__,stats=stats,
                slots={hex(s):hex(t) for s,t in SLOTS.items()},fdes=fdes,
                steps=m.steps,visited=len(m.seen),instructions=ops,controls=controls(im),
                cases_sha256=sha256(raw).hexdigest(),
                writer_sha256=sha256((HERE/'hashed.hex').read_bytes()).hexdigest())


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['stats'],result['steps'],'steps',result['visited'],'visited')
