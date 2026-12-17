"""Recompute the checkpoint history, signer and certificate context decisions."""
from collections import Counter
from hashlib import sha256
from random import Random
import json, sys, struct
import capstone as cs
from initial import Init, HERE, START, KEYS, HISTORY, STAKE, JAILED, MAX, x

SLOTS = [None,0x64fdb50,0x64fdb70,0x64fdb90]
FRACTIONS = [None,0,0x3f50624dd2f1a9fc,0x3fe3333333333333]


def plans(sets):
    rng = Random(0x2cbfd10)
    def key():
        return rng.randbytes(20).hex()
    def layout(n):
        if n<=23 and rng.randrange(2):
            return None
        cap = n+rng.randrange(6)
        return [cap,rng.randrange(cap*2) if n else MAX]
    yield [0,[91,92],93,[],0,[],[],None,None]
    fifth, = set(sets[SLOTS[3]])-set(sets[0x64fdb30])
    for tag,slot in enumerate(SLOTS[1:],1):
        chain = sets[slot]
        for mask in range(1<<len(chain)):
            entries = [[k,key()] for i,k in enumerate(chain) if mask>>i&1]
            if tag!=3:
                entries.append([fifth,key()])
            yield [tag,[7,11],mask,entries,0 if mask%2 else None,[[0,[]]],[[0,121]],None,None]
        for n in (0,1,2,4,5,7,8,9,10,11,12,13,17,22,23,24,29,30,31,32,33,45,65):
            pair = [rng.getrandbits(64),rng.choice([0,12,MAX,1<<63,rng.getrandbits(64)])]
            entries = [[k,chain[i%2]] for i,k in enumerate(chain)]
            entries.extend([[key(),key()] for _ in range(rng.randrange(7))])
            jl,sl = layout(n),layout(n)
            j,s = [],[]
            for i in range(n):
                k = MAX-n+i+1 if n%2 else i
                j.append([k,sorted({key() for _ in range(rng.randrange(3))})])
                s.append([k,rng.randrange(1,65536) if i%4 else None])
            if jl is not None:
                rng.shuffle(j)
            if sl is not None:
                rng.shuffle(s)
            yield [tag,pair,rng.choice([0,1,MAX,1<<63]),entries,
                   None if n%2 else len(entries),j,s,jl,sl]
        yield [tag,[MAX,0],MAX,[[fifth,key()]],None,
               [[1,[key()]],[3,[]],[1,[key()]]],[[0,5],[0,6],[1,9],[1,None]],[7,6],[5,3]]


def expected(q,sets):
    tag,pair,e,entries,head,j,s,jl,sl = q
    if not tag:
        return None
    signers = sorted({v for k,v in entries if k in sets[SLOTS[tag]]})
    def history(rows):
        projected = {k:v for k,v in rows if v is not None}
        return [[k,projected[k]] for k in sorted(projected)[-30:]]
    return [history(j),history(s),pair[1],pair[1],pair,max(pair[1],e),0,signers,FRACTIONS[tag]]


def controls(im,sets):
    q = [3,[12,26],87,[[k,('%040x'%(i+1))] for i,k in enumerate(sets[SLOTS[3]])],3,
         [[1,[]]],[[1,77]],None,None]
    ref = expected(q,sets)
    changed = {}
    for pc,old,new in [(0x2cbfd2d,0x20,0x18),(0x2cbfd31,0x18,0x20),(0x2cbfd75,3,4),
                       (0x2cbfeb1,0xc1,0x81),(0x2cbffba,0x72,0x77),(0x2af6ce6,0x74,0x75),
                       (0x46e7fae,0x49,0x4a),(0x3ced253,0x3c,0x3b)]:
        m = Init(im,{pc:new})
        assert im.blob[im.offset(pc)]==old,(hex(pc),hex(im.blob[im.offset(pc)]))
        m.init_keys()
        out = m.evaluate(q)
        assert out!=ref
        changed[hex(pc)] = [old,new,{str(i):b for i,(a,b) in enumerate(zip(ref,out)) if a!=b}]
    return changed


def freeze(name,data):
    f = HERE/name
    if sys.argv[1:]==['--write']:
        f.write_bytes(data)
    assert f.read_bytes()==data


def evidence(im):
    m = Init(im)
    sets = m.init_keys()
    assert [len(sets[s]) for s in SLOTS[1:]]==[4,4,5]
    assert set(sets[0x64fdb30])<set(sets[0x64fdb90])
    cases,stats = [],Counter()
    for i,q in enumerate(plans(sets)):
        try:
            result = m.evaluate(q)
            assert result==expected(q,sets),(result,expected(q,sets))
        except Exception:
            print(i,hex(m.last),m.log[-5:])
            raise
        if result is not None:
            stats['signers'] += len(result[7])
            stats['jailed'] += len(result[0])
            stats['stakes'] += len(result[1])
            stats['projected'] += m.projected
            stats['empty_stake_rows'] += len(q[6])-m.projected
            stats['base_wins'] += int(result[5]>q[2])
            stats['tree_signers' if q[4] is None else 'ring_signers'] += 1
        stats['tag'+str(q[0])] += 1
        cases.append(json.dumps([q,result],separators=(',',':'))+'\n')
    raw = ''.join(cases).encode()
    print(len(cases),stats,flush=True)
    freeze('cases.jsonl',raw)
    seen = m.machine.seen
    ops,extents = {},{}
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    for start in sorted({im.fde(pc)[0] for pc in seen}|{0x2cc1120}):
        _,end = im.exact_fde(start)
        blob = m.machine.read_code(start,end-start)
        extents[hex(start)] = dict(end=hex(end),offset=im.offset(start),sha256=sha256(blob).hexdigest(),
                                   visited=sum(start<=pc<end for pc in seen))
        parts = list(md.disasm(blob,start))
        assert sum(op.size for op in parts)==len(blob)
        for op in parts:
            pc = op.address
            if pc in seen or 0x2cc18e5<=pc<=0x2cc18f5 or 0x2cc23c1<=pc<=0x2cc23c9:
                ops[hex(pc)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str,pc in seen]
                if pc in seen:
                    assert m.machine.cache[pc].size==op.size,hex(pc)
    assert len(seen)==sum(op[2] for op in ops.values())
    for pc,dest in [(0x2cc18f5,START),(0x2cbfe14,0x451d490),(0x2cbfe99,0x22bd170),
                    (0x2cbff63,HISTORY),(0x2cbff8b,JAILED),(0x2cbffa5,STAKE)]:
        assert x.decode(m.machine.read_code,pc).target==dest
    rel = im.relative()
    table = m.machine.read_code(0x458800,32)
    assert list(struct.unpack('<4Q',table))[1:]==FRACTIONS[1:]
    assert rel[0x64e5be8]==0x46f3fc0 and rel[0x64e74f0]==0x4dff980
    return dict(target=x.SHA256,capstone=cs.__version__,plans=len(cases),stats=stats,
                globals={hex(slot):[hex(rel[slot]),sets[slot]] for slot in KEYS},
                fractions=table.hex(),cases_sha256=sha256(raw).hexdigest(),fdes=extents,
                instructions=ops,visited=len(seen),steps=m.machine.steps,controls=controls(im,sets))


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['visited'],'visited',result['steps'],'steps',len(result['controls']),'controls')
