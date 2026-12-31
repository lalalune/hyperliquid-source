"""Recompute the peer-IP selection, projection, rule lookup and report decision."""
from collections import Counter
from hashlib import sha256
from random import Random
import importlib.util
import json,sys
import capstone as cs
from ip115 import Ips, HERE, BUILD, FILTER, QUERY, IP, x, key

spec = importlib.util.spec_from_file_location('stake_expected',
          HERE.parent/'RE-012-node115-gossip-stake-projection'/'verify.py')
stake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stake)
PAIRS = [[a,'192.0.2.'+str(i+1)] for i,a in enumerate(
    ['10.1.1.7','172.16.0.1','172.31.0.2','192.168.1.2','172.15.0.1','172.32.0.1',
     '192.169.0.1','192.167.0.1','127.0.0.1','169.254.0.2','0.0.0.0'])]
A,B,C,D = [key(i).hex() for i in [1,2,3,4]]


def fixture(sets,chain=3):
    k = sets[stake.SLOTS[chain]][0]
    entries = [[A,C,PAIRS[0][0]],[B,D,PAIRS[1][1]],[k,A,PAIRS[2][0]]]
    return [chain,A,entries,1,[None,[[A,6]]],[[None,[[B,3]]]],1,[3],[5,6],
            PAIRS,[[PAIRS[0][1],1],[PAIRS[2][0],0]],1,True]


def plans(sets):
    rng = Random(BUILD)
    for chain in [1,2,3]:
        for local in [None,A,C]:
            for first in [None,0,1]:
                for second in [None,0,1]:
                    q = fixture(sets,chain)
                    q[1] = local
                    q[10] = [[PAIRS[0][i],v] for i,v in enumerate([first,second]) if v is not None]
                    q[11] = rng.choice([None,len(q[10])])
                    q[12] = first!=second
                    yield q
        q = fixture(sets,chain)
        q[2][1][1] = C
        yield q
        q = fixture(sets,chain)
        q[5] = [[None,[[B,8]]],[None,[]],[None,[[A,1]]]]
        q[6] = 3
        yield q
        for n in [0,1,2,4,5,11,12,20,21,63,64,65,83]:
            entries = [[key(10+i).hex(),key(201+i).hex(),'198.51.100.'+str(i+1)] for i in range(n)]
            w = [[k,i] for i,(k,_,_) in enumerate(entries)]
            rules = [[a,1] for _,_,a in entries]
            yield [chain,None,entries,n,[None,w],[],0,[],[],[],rules,n,True]
        for side in [0,1]:
            q = fixture(sets,chain)
            q[2] = [[key(20+i).hex(),key(301+i).hex(),pair[side]] for i,pair in enumerate(PAIRS)]
            q[2].append([sets[stake.SLOTS[chain]][0],A,'203.0.113.1'])
            q[1] = A if side else None
            q[4] = [None,[[k,1] for k,_,_ in q[2]]]
            yield q
        for _ in range(24):
            pool = sets[stake.SLOTS[chain]]+[key(10+i).hex() for i in range(rng.randrange(25))]
            def random_ip():
                return rng.choice(rng.choice(PAIRS))
            entries = [[k,rng.choice(pool),random_ip()] for k in pool if rng.randrange(5)]
            rules = [[addr,rng.randrange(2)] for addr in sorted({random_ip() for i in range(12)})]
            def head(items):
                return rng.choice([None,len(items)]) if len(items)<=11 else rng.randrange(len(items)+1)
            def snap():
                raw = rng.sample(pool,rng.randrange(len(pool)+1))
                return [rng.choice([None,0,1,3,8]),[[k,rng.randrange(6)] for k in raw]]
            history = [snap() for _ in range(rng.randrange(5))]
            local = rng.choice([None,rng.choice(pool)])
            yield [chain,local,entries,head(entries),snap(),history,rng.randrange(len(history)+1),
                   rng.sample(range(1,40),rng.randrange(24)),rng.sample(range(1,40),rng.randrange(24)),
                   PAIRS,rules,head(rules),bool(rng.randrange(2))]


def private(ip):
    a,b,_,_ = IP(ip).packed
    return a==10 or (a==172 and 16<=b<=31) or (a,b)==(192,168)


def expected(q,sets,stats):
    chain,local,entries,head,current,history,hh,excluded,other,pairs,rules,rh,report = q
    signers = {k:v for k,v,_ in entries}
    group = sets[0x64fdb30] if chain==3 else sets[stake.SLOTS[chain]]
    main = sorted({signers[k] for k in group if k in signers})
    selected = set()
    for limit,weights in [current]+history[-2:]:
        rows = stake.expected([chain,limit,0,weights,list(signers.items()),[],[],0,0],
                              sets,Counter())[0]
        selected.update(k for k,_ in rows)
    forward,reverse = {},{}
    for a,b in pairs:
        forward.setdefault(a,b)
        reverse.setdefault(b,a)
    raw,kept = {},[]
    stats['local_main' if local in main else 'other'] += 1
    for k,v,ip in sorted(entries):
        if v in selected:
            if local in main:
                addr = ip if private(ip) else reverse.get(ip,ip)
            else:
                addr = forward.get(ip,ip) if private(ip) else ip
            stats['translated'] += int(ip!=addr)
            stats['duplicate'] += int(v in raw)
            raw[v] = addr
    table = dict(rules)
    missing,query,answers = [],[],[]
    ordered = [[v,a] for v,a in sorted(raw.items())]
    for v,ip in ordered:
        query.append(ip)
        val = table.get(ip)
        if val is None and private(ip) and ip in forward:
            val = table.get(forward[ip])
            stats['fallback'] += int(val is not None)
        result = 2 if val is None else 1-val
        answers.append(result)
        stats[['allow','block','missing'][result]] += 1
        if result==2:
            missing.append([v,ip])
        if not result or (result==2 and chain!=3):
            kept.append([v,ip])
    notice = missing if chain==3 and report and missing else None
    stats['reports'] += int(notice is not None)
    stats['source_tree'] += int(head is None)
    stats['rule_tree'] += int(rh is None)
    stats['output_tree'] += int(len(kept)>64)
    stats['retained'] += len(kept)
    fields = [sorted(excluded),main,sorted(other)]
    return [[ordered,*fields],[kept,*fields],query,answers,missing,notice]


def controls(im):
    changed = {}
    for pc,old,new in [(0x5b2abf9,2,0),(0x5b2ad44,0x74,0x75),(0x5ab7c99,0x74,0x75),
                       (0x5b2b16f,3,2),(0x5b2b252,0x84,0x85),(0x4d56b92,1,0),
                       (0x4d56c9a,0x45,0x44),(0x4fbf450,2,3),(0x543f5a7,0x74,0x75)]:
        assert im.blob[im.offset(pc)]==old
        m = Ips(im,{pc:new})
        sets = m.init_keys()
        q = fixture(sets)
        out = m.make(q)
        before = expected(q,sets,Counter())
        assert out!=before,hex(pc)
        changed[hex(pc)] = [old,new,q,before,out]
    return changed


def freeze(name,data):
    f = HERE/name
    if sys.argv[1:]==['--write']:
        f.write_bytes(data)
    assert f.read_bytes()==data


def evidence(im):
    table_hash = Ips(im).table_hash()
    m = Ips(im)
    sets = m.init_keys()
    stats,lines = Counter(),[]
    for i,q in enumerate(plans(sets)):
        try:
            result = m.make(q)
            assert result==expected(q,sets,stats)
        except Exception:
            print(i,hex(m.last),m.log[-4:])
            raise
        lines.append(json.dumps([q,result],separators=(',',':'), sort_keys=True)+'\n')
    print(len(lines),stats,flush=True)
    raw = ''.join(lines).encode()
    freeze('cases.jsonl',raw)
    seen = m.machine.seen-{0x5b2b26e}
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    ops,extents = {},{}
    context = {0x4dfe6d0:[0x4dfe807,0x4dfe821],0x2af7150:[0x2af7272,0x2af728c]}
    for start in sorted({im.fde(pc)[0] for pc in seen}|set(context)|{0x5b09ce0}):
        _,end = im.exact_fde(start)
        blob = m.machine.read_code(start,end-start)
        extents[hex(start)] = dict(end=hex(end),offset=im.offset(start),sha256=sha256(blob).hexdigest(),
                                   visited=sum(start<=pc<end for pc in seen))
        parts = list(md.disasm(blob,start))
        assert sum(op.size for op in parts)==len(blob),hex(start)
        for op in parts:
            pc = op.address
            if pc in seen or pc in context.get(start,[]) or start==FILTER:
                ops[hex(pc)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str,pc in seen]
                if pc in seen:
                    assert m.machine.cache[pc].size==op.size,hex(pc)
    assert len(seen)==sum(row[2] for row in ops.values())
    for pc,dst in [(0x5b2ab2a,0x5345da0),(0x5b2ac16,0x543d120),(0x5b2ac80,0x451d7f0),
                   (0x5b2aea6,0x5b95f50),(0x5b95f6c,0x5ab7c60),(0x5ab7c75,0x543f480),
                   (0x5b2b226,0x5b7bc60),(0x5b2b238,0x4dbfa80),(0x5b7bddd,0x4f2c470),
                   (0x4f2c4f9,0x4fbf270)]:
        assert x.decode(m.machine.read_code,pc).target==dst
    rel = im.relative()
    for addr,slot,dest in [(0x4dfe807,0x64e5bf0,BUILD),(0x4dfe821,0x64e7408,FILTER),
                           (0x2af7272,0x64e5bf0,BUILD),(0x2af728c,0x64e7408,FILTER),
                           (0x5b2aaa5,0x64e8d08,0x4224b30),(0x4fbf446,0x64eb298,QUERY)]:
        blob = bytes.fromhex(ops[hex(addr)][0])
        assert blob[:2]==b'\xff\x15' and addr+6+int.from_bytes(blob[2:],'little',signed=True)==slot
        assert rel[slot]==dest
    slots = {hex(slot):hex(rel[slot]) for slot in (0x64e5bf0,0x64e7408,0x64eb298,0x64e8d08,0x64fdf90)}
    return dict(target=x.SHA256,capstone=cs.__version__,plans=len(lines),stats=stats,
                cases_sha256=sha256(raw).hexdigest(),slots=slots,table_sha256=table_hash,
                fdes=extents,instructions=ops,visited=len(seen),steps=m.machine.steps,
                controls=controls(im),report_boundary=['0x5b2b26e','0x5b2b371'])


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2, sort_keys=True)+'\n').encode())
    print(x.SHA256,result['visited'],'visited',result['steps'],'steps',len(result['controls']),'controls')
