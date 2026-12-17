"""Rebuild the post-apply execution messages from synthetic state."""
from collections import Counter
from hashlib import sha256
from random import Random
import json,sys
import capstone as cs
from publication import HERE, Publication, x, key, MAX

SLOTS = [None,0x64fdb50,0x64fdb70,0x64fdb90]


def sample(entries,head=0):
    return [9,entries,head,[[1,7],[3,29],[4,29]],2,[7,8],[15,17],321,1,45,False,3]


def choice(i,tag,value):
    return [i,[0,[[0,[[9,tag,value]]]]]]


def cases():
    rng = Random(0x4dfe6d0)
    yield sample([])
    for n in range(6):
        for h in [None,*range(n+1)]:
            yield sample([[14,[h,[[0,[[9,i+1,i+2]]] for i in range(n)]]]],None)
    for n in [1,2,5,11,12,20,21,30,63,64,65,66,73,92]:
        items = [choice(i,1+i,MAX-i) for i in range(n)]
        yield sample(items,n)
        for i in sorted({0,n//2,n-1}):
            yield sample(items[:i]+[choice(i,0,7)]+items[i+1:],n+2)
    for specs in [[(8,1),(8,2),(7,3)],[(8,1),(8,0),(9,3)],[(8,0),(8,4),(9,3)]]:
        yield sample([choice(i,v,i) for i,v in specs],3)
    for n in [0,1,2,4,11,12,20,21,23,61,64,65,79]:
        for i in range(6):
            entries = []
            for j in range(n):
                items = []
                for _ in range(rng.randrange(6)):
                    rows = [[k,rng.choice([0,1,2,2**31,2**32-1]),rng.getrandbits(64)]
                            for k in rng.sample(range(1,8),rng.randrange(8))]
                    ih = rng.choice([None,rng.randrange(1+len(rows))])
                    items.append([ih,rows])
                entries.append([1+j,[rng.choice([None,rng.randrange(len(items)+1)]),items]])
            sign = [[k+1,rng.randrange(1,45)] for k in range(n)]
            exclude = rng.sample(range(1,50),rng.randrange(24))
            cloned = rng.sample(range(1,50),rng.randrange(24))
            def layout():
                return None if i%2 and n<=11 else rng.randrange(n+1)
            yield [i or None,entries,layout(),sign,layout(),exclude,cloned,
                   rng.getrandbits(64),i%2,rng.choice([0,1,MAX]),bool(i%3),i%3+1]


def expected(q,sets,stats):
    local,entries,_,sign,_,excluded,cloned,word,flag,execution,closed,chain = q
    selected = None
    if local is not None:
        accepted = {}
        for k,(head,items) in entries:
            if not items:
                continue
            if head is None:
                pos = 0
                stats['candidate_tree'] += 1
            else:
                first = len(items)+1-head
                pos = min(first,len(items)-1)
                stats['split' if first<len(items) else 'contiguous'] += 1
            ih,rows = items[pos]
            table = {i:[v,w] for i,v,w in rows}
            if local in table:
                accepted[k] = table[local]
                stats['inner_tree' if ih is None else 'inner_ring'] += 1
            else:
                stats['miss'] += 1
        selected = []
        for k,(v,w) in sorted(accepted.items()):
            if not v:
                stats['stop_later' if selected else 'stop_first'] += 1
                break
            selected.append([k,v,w])
        stats['large' if len(selected)>64 else 'small'] += 1
        stats['selected'] += len(selected)
    else:
        stats['absent'] += 1
    signers = set(dict(sign).values())-set(excluded)
    stats['filtered_signers'] += len(signers)
    stats['dropped' if closed else 'received'] += 1
    stats['excluded'] += len(excluded)
    stats['cloned'] += len(cloned)
    weights = [[k,1+2000//(len(sets[SLOTS[chain]])-3) if sign else 1] for k in sets[SLOTS[chain]]]
    if sign:
        weights.insert(0,[key(dict(sign)[1]).hex(),1000])
    return [selected,sorted(cloned),sorted(signers),word,flag,execution,sorted(excluded),weights]


def controls(im):
    q = sample([choice(i,i+4,MAX-i) for i in range(3)])
    q[6] = list(range(15))
    seam = sample([[42,[3,[[0,[[9,i+1,i]]] for i in range(3)]]]])
    pairs = {}
    for pc,old,new,t in [(0x4dfef62,0x74,0x75,q),(0x5ba42bc,0x74,0x75,q),
                         (0x5ba4556,0x74,0x75,q),(0x53d794f,0x72,0x73,seam),
                         (0x57e7368,0x10,0x30,q),(0x57e736d,0x98,0x97,q),
                         (0x5b8e088,0x84,0x85,q),(0x3dc9f3c,0x4c,0x4b,q),
                         (0x4dff225,0x30,0x10,q)]:
        assert im.blob[im.offset(pc)]==old
        m = Publication(im,{pc:new})
        sets = m.init_keys()
        before = expected(t,sets,Counter())
        after = m.evaluate(t)
        assert before!=after,hex(pc)
        pairs[hex(pc)] = [old,new,t,before,after]
    return pairs


def freeze(name,data):
    path = HERE/name
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data


def evidence(im):
    m = Publication(im)
    sets = m.init_keys()
    stats,lines = Counter(),[]
    for i,q in enumerate(cases()):
        try:
            result = m.evaluate(q)
            assert result==expected(q,sets,stats)
        except Exception:
            print(i,hex(m.last),m.log[-5:])
            raise
        lines.append(json.dumps([q,result],separators=(',',':'))+'\n')
    print(len(lines),stats,flush=True)
    raw = ''.join(lines).encode()
    freeze('cases.jsonl',raw)
    # These two instructions represent a boundary, not interpreted calls.
    boundaries = {0x4dfe756:0x4dfe7b2,0x4dfe807:0x4dfe94c}
    seen = m.machine.seen-set(boundaries)
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    ops,extents = {},{}
    for start in sorted({im.fde(pc)[0] for pc in seen}|{0x4dfe550}):
        _,end = im.exact_fde(start)
        blob = m.machine.read_code(start,end-start)
        extents[hex(start)] = dict(end=hex(end),offset=im.offset(start),sha256=sha256(blob).hexdigest(),
                                   visited=sum(start<=pc<end for pc in seen))
        parts = list(md.disasm(blob,start))
        assert sum(op.size for op in parts)==len(blob),hex(start)
        for op in parts:
            pc = op.address
            if pc in seen or start in (0x4dfe550,0x4dfe6d0):
                ops[hex(pc)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str,pc in seen]
                if pc in seen:
                    assert m.machine.cache[pc].size==op.size,hex(pc)
    assert len(seen)==sum(row[2] for row in ops.values())
    for pc,dst in [(0x4dfef58,0x5347470),(0x4dff081,0x4d55e30),(0x4d55e70,0x5ba4680),
                   (0x5ba4719,0x53d78c0),(0x4dff129,0x5ba41c0),(0x4dff15a,0x5b2d510),
                   (0x4dff29d,0x57e71b0),(0x57e71e6,0x522d980),(0x57e72e2,0x451d9a0),
                   (0x57e734f,0x5348950),(0x4dff6aa,0x581aeb0),(0x4dff753,0x5a52040)]:
        assert x.decode(m.machine.read_code,pc).target==dst
    rel = im.relative()
    slots = {hex(slot):hex(rel[slot]) for slot in (0x64e74f0,0x64e5bf0,0x64e7408,0x64e7fc0,0x64e8050)}
    locs = {}
    for slot in (0x649cce0,0x649ccf8,0x649cd10,0x649cd28,0x649cd40):
        path = m.machine.read_code(rel[slot],int.from_bytes(m.machine.read_code(slot+8,8),'little'))
        lc = m.machine.read_code(slot+16,8)
        locs[hex(slot)] = [path.decode(),int.from_bytes(lc[:4],'little'),int.from_bytes(lc[4:],'little')]
    return dict(target=x.SHA256,capstone=cs.__version__,plans=len(lines),stats=stats,
                cases_sha256=sha256(raw).hexdigest(),slots=slots,locations=locs,fdes=extents,
                instructions=ops,visited=len(seen),steps=m.machine.steps,controls=controls(im),
                bypass={hex(k):hex(v) for k,v in boundaries.items()})


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['visited'],'visited',result['steps'],'steps',len(result['controls']),'controls')
