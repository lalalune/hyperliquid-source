"""Recompute the node #115 stake and signer projection at 0x4dff980."""
from collections import Counter
from hashlib import sha256
from random import Random
import json, sys
import capstone as cs
from stake115 import Stake, HERE, MAX, PROJECT, x
from initial import KEYS

SLOTS = [None,0x64fdb50,0x64fdb70,0x64fdb90]


def plans(sets):
    rng = Random(PROJECT)
    a,b,c,d = ['%040x'%i for i in range(1,5)]
    yield [0,None,0,[],[],[],[],0,0]
    for tag,slot in enumerate(SLOTS[1:],1):
        keys = sets[slot]
        k = keys[0]
        def fixed(rows,limit=None,threshold=0,own=(),sign=None):
            addresses = [u for u,v in rows]
            if sign is None:
                sign = [[u,u] for u in addresses]
            return [tag,limit,threshold,rows,sign,list(own),[a,b,c,d,k],len(rows),len(sign)]
        for n in range(len(keys)+1):
            yield fixed([[u,0] for u in keys[:n]]+[[a,0]])
            yield fixed([[u,1] for u in keys[:n]])
        for w in [0,1,MAX//1000,MAX//1000+1,MAX-1,MAX]:
            yield fixed([[a,1],[b,w],[c,0]])
            yield fixed([[a,w],[b,2],[k,3]],sign=[[a,d],[k,d],[b,d]])
        for limit in [0,1,2,3,4,5,MAX,None]:
            yield fixed([[a,99],[b,9],[c,9],[k,1]],limit)
            yield fixed([[a,99],[b,9],[c,19],[k,1]],limit,7,[[a,a,6],[b,b,7],[c,a,8]])
        yield fixed([[a,0],[b,0],[c,0]])
        yield fixed([[a,1],[b,2],[k,4]],1,MAX,[[a,a,MAX],[b,b,MAX-1]],[[a,c],[b,c]])
        yield fixed([[a,2],[b,1],[k,0]],sign=[[a,d],[b,d],[k,d]])
        yield fixed([[a,100],[b,1],[c,2]],sign=[])
        yield fixed([[a,1],[k,1]],sign=[[a,k],[k,b]])
        for n in [11,12,20,21,58,59,60,61,64,65,93]:
            raw = [rng.randbytes(20).hex() for _ in range(n)]
            for head in [None,n+4]:
                yield [tag,None,0,[[u,1+i%7] for i,u in enumerate(raw)],[[u,u] for u in raw],
                       [],raw[:11],head,n-2]
        for _ in range(45):
            pool = keys+[rng.randbytes(20).hex() for _ in range(rng.randrange(2,30))]
            n = rng.randrange(1,len(pool)+1)
            weights = [[u,rng.choice([0,1,7,8,rng.getrandbits(43)])] for u in rng.sample(pool,n)]
            sign = [[u,rng.choice(pool)] for u in pool if rng.randrange(4)]
            minimum = rng.choice([0,7,MAX])
            own = [[u,u if rng.randrange(3) else rng.choice(pool),rng.choice([6,7,8,MAX])]
                   for u in pool if rng.randrange(2)]
            active = rng.sample(pool,rng.randrange(min(11,len(pool))+1))
            head = rng.choice([None,rng.randrange(2*n+2)])
            sh = None if len(sign)<=11 and rng.randrange(2) else rng.randrange(len(sign)+1)
            yield [tag,rng.choice([None,0,1,2,7,8,n,MAX]),minimum,weights,sign,own,active,head,sh]


def expected(q,sets,stats):
    tag,limit,minimum,weights,sign,own,active,_,_ = q
    if not tag:
        return None
    group = set(sets[SLOTS[tag]])
    table = dict(sign)
    meets = {u for u,v,w in own if u==v and w>=minimum}
    ranked = sorted(weights,key=lambda e:(e[0] not in group,-e[1],e[0]))
    accepted = [(u,v) for u,v in ranked if u in table and (u in group or not minimum or u in meets)]
    raw = dict(sorted(accepted[:limit]))
    if raw and not any(raw.values()):
        for u in group.intersection(raw):
            raw[u] = 1
            stats['unit'] += 1
    total = sum(raw.values())
    if total>MAX:
        stats['sum_overflow'] += 1
    elif raw and not total:
        stats['nonempty_zero'] += 1
    else:
        for i,(u,v) in enumerate(raw.items()):
            if v*1000>MAX:
                stats['multiply_overflow' if i==0 else 'prefix_only'] += 1
                break
            raw[u] = v*1000//total
        else:
            part = [raw.get(u,0) for u in group]
            diff = 2*sum(raw.values())-3*(sum(part)-max(part))
            if diff>=0:
                stats['bonus' if raw else 'empty_bonus'] += 1
                for u in group:
                    raw[u] = raw.get(u,0)+1+diff//(len(group)-3)
            else:
                stats['negative_difference'] += 1
    projected = {table.get(u,u):raw[u] for u in sorted(raw)}
    stats['weight_collisions'] += len(raw)-len(projected)
    return [[[u,w] for u,w in sorted(projected.items())],sorted({table.get(u,u) for u in active})]


def controls(im,sets):
    a,b,c = ['%040x'%i for i in range(1,4)]
    k = sets[SLOTS[3]][0]
    q = [3,2,7,[[a,29],[b,6],[k,2]],[[a,c],[b,a],[k,b]],[[a,a,7],[b,b,8]],[a,b,k],0,0]
    zero = [3,None,0,[[k,0]],[[k,c]],[],[k],0,0]
    both = [3,None,0,[[u,1] for u in sets[SLOTS[3]][:2]],[[u,c] for u in sets[SLOTS[3]][:2]],[],[k],0,0]
    changed = {}
    for pc,old,new,fixture in [(0x4224d23,0x74,0x75,q),(0x3d5d8c3,0x82,0x86,q),
                               (0x3d5d78a,0x84,0x85,q),(0x4224d85,0x85,0x84,zero),
                               (0x422529d,0xe8,0xe7,q),(0x42253c7,3,2,both),
                               (0x42254d4,0xfd,0xfe,q),(0x42254fa,1,2,zero),
                               (0x37bf899,0x3c,0x3b,q),(0x4224b51,3,4,q)]:
        assert im.blob[im.offset(pc)]==old,(hex(pc),hex(im.blob[im.offset(pc)]))
        m = Stake(im,{pc:new})
        m.init_keys()
        out = m.convert(fixture)
        ref = expected(fixture,sets,Counter())
        assert out!=ref,hex(pc)
        changed[hex(pc)] = [old,new,fixture,ref,out]
    return changed



def freeze(name,data):
    f = HERE/name
    if sys.argv[1:]==['--write']:
        f.write_bytes(data)
    assert f.read_bytes()==data


def evidence(im):
    m = Stake(im)
    sets = m.init_keys()
    assert [len(sets[s]) for s in SLOTS[1:]]==[4,4,5]
    cases,stats = [],Counter()
    for i,q in enumerate(plans(sets)):
        try:
            result = m.convert(q)
            assert result==expected(q,sets,stats)
        except Exception:
            print(i,hex(m.last),m.log[-5:])
            raise
        stats['tag'+str(q[0])] += 1
        if result is not None:
            stats['weight_tree' if q[7] is None else 'weight_ring'] += 1
            stats['signer_tree' if q[8] is None else 'signer_ring'] += 1
            stats['output_tree' if len(result[0])>64 else 'output_ring'] += 1
            stats['weights'] += len(result[0])
            stats['members'] += len(result[1])
        cases.append(json.dumps([q,result],separators=(',',':'))+'\n')
    raw = ''.join(cases).encode()
    print(len(cases),stats,flush=True)
    freeze('cases.jsonl',raw)
    seen = m.machine.seen
    ops,extents = {},{}
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    callers = {0x2af6580:[0x2af6adb,0x2af6bb9,0x2af6c2f,0x2af6d00],0x4dfe6d0:[0x4dfed81,0x4dfee85]}
    for start in sorted({im.fde(pc)[0] for pc in seen}|set(callers)):
        _,end = im.exact_fde(start)
        blob = m.machine.read_code(start,end-start)
        extents[hex(start)] = dict(end=hex(end),offset=im.offset(start),sha256=sha256(blob).hexdigest(),
                                   visited=sum(start<=pc<end for pc in seen))
        parts = list(md.disasm(blob,start))
        assert sum(op.size for op in parts)==len(blob),hex(start)
        for op in parts:
            pc = op.address
            if pc in seen or pc in callers.get(start,[]):
                ops[hex(pc)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str,pc in seen]
                if pc in seen:
                    assert m.machine.cache[pc].size==op.size,hex(pc)
    assert len(seen)==sum(op[2] for op in ops.values())
    for pc,dest in [(0x4224c9b,0x3d70a50),(0x4224d7a,0x3bcc5b0),(0x42254aa,0x3bcb9a0),
                    (0x4dffa2e,0x5b8bda0),(0x4dffa3b,0x4dc0200),(0x4dffa9d,0x451f060)]:
        assert x.decode(m.machine.read_code,pc).target==dest
    rel = im.relative()
    for pc in (0x2af6adb,0x2af6c2f,0x4dfed81,0x4dff9a1):
        assert x.decode(m.machine.read_code,pc).next+int.from_bytes(
            bytes.fromhex(ops[hex(pc)][0])[-4:],'little',signed=True)==(
                0x64e8d08 if pc==0x4dff9a1 else 0x64e74f0)
    assert rel[0x64e5be8]==0x46f3fc0 and rel[0x64e74f0]==PROJECT and rel[0x64e8d08]==0x4224b30
    return dict(target=x.SHA256,capstone=cs.__version__,plans=len(cases),stats=stats,
                globals={hex(slot):[hex(rel[slot]),sets[slot]] for slot in KEYS},
                cases_sha256=sha256(raw).hexdigest(),fdes=extents,instructions=ops,
                visited=len(seen),steps=m.machine.steps,controls=controls(im,sets))


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['visited'],'visited',result['steps'],'steps',len(result['controls']),'controls')
