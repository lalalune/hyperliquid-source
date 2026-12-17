"""Static #115 decisions and instruction traces for post-apply publication."""
from collections import Counter
from hashlib import sha256
from random import Random
import json,sys
import capstone as cs
import startup
from state115 import HERE, Publisher, SEND, PROJECT, SWAP, POP, x

MAX = (1<<64)-1


def cases():
    rng = Random(425)
    def keys(n):
        return sorted({rng.randbytes(20).hex() for _ in range(n)})
    j = [[8,keys(1)],[2,[]],[12,keys(11)],[10,keys(1)]]
    s = [[19,100],[7,None],[8,13],[16,None],[14,15]]
    first = [j,s,123,[0x0302010a,None,0x0302010a,0,0xffffffff],23,True,[5,4],[7,6],1]
    filled = s[:-2]+[[16,1401],s[-1]]
    yield [2,7],[first,first,[j,filled,5,None,0,True,[4,7],[5,9],0]]
    yield [2,7],[[*first[:5],False,*first[6:]],[j,filled,MAX,[],MAX,False,[5,3],[6,1],1]]
    for i in range(100):
        n = [0,1,2,4,5,8,10,11,12,15,16,20,21,22,23,24,31,32,33,51][i%20]
        start = [1,3,1<<63,MAX-n-20,0][i//20]
        def layout():
            if n<=23 and rng.randrange(2):
                return None
            cap = n+rng.randrange(6)
            return [cap,rng.randrange(cap*2) if n else MAX]
        def make():
            return [[start+k,keys(rng.choice([0,1,1,2,3,4,9,11]))] for k in range(n)],[
                [start+k,rng.randrange(1,65536) if rng.randrange(4) else None] for k in range(n)]
        bounds = [rng.choice([0,MAX,start,start+n//2,max(0,start-1)]) for _ in range(2)]
        inputs = []
        for j,s in (make(),make(),make()):
            jl,sl = layout(),layout()
            if jl is not None and rng.randrange(2):
                rng.shuffle(j)
            if sl is not None and rng.randrange(2):
                rng.shuffle(s)
            order = None if rng.randrange(5)==0 else [rng.choice([None,rng.getrandbits(32),0]) for _ in range(rng.randrange(17))]
            inputs.append([j,s,rng.getrandbits(64),order,rng.getrandbits(64),i%4==0,jl,sl,i%2])
        yield bounds,inputs


def check(m,bounds,inputs,stats):
    m.start(bounds)
    result = []
    for row in inputs:
        j,s,e,order,ms,closed,jl,sl,_ = row
        actual = m.publish(row)
        out = [[],[],e]
        for k,(items,layout) in enumerate([(j,jl),(s,sl)]):
            if layout is None:
                stats['tree_internal' if len(items)>11 else 'tree_leaf_or_empty'] += 1
            elif items and layout[1]%layout[0]+len(items)>layout[0]:
                stats['wrapped'] += 1
            else:
                stats['flat'] += 1
            for key,payload in reversed(items):
                if key<=bounds[k]:
                    stats['stop'] += 1
                    break
                if payload is not None:
                    out[k].append([key,payload])
                else:
                    stats['skip'] += 1
        bounds = [max((a for a,_ in out[k]),default=bounds[k]) for k in range(2)]
        assert actual==[[bounds,order or [],ms],out,1 if closed else 2,int(not closed)]
        result.append([row,actual])
        stats['dropped' if closed else 'received'] += 1
        stats['jailed'] += len(out[0])
        stats['stakes'] += len(out[1])
        stats['empty_both'] += int(not out[0] and not out[1])
        stats['slots'] += len(order or [])
    return result


def freeze(name,data):
    f = HERE/name
    if sys.argv[1:]==['--write']:
        f.write_bytes(data)
    assert f.read_bytes()==data


def controls(im):
    bounds,inputs = next(cases())
    m = Publisher(im)
    m.start(bounds)
    first = inputs[0]
    ref = m.publish(first)
    changes = {}
    for pc,old,new in [(0x4dfebbd,0x86,0x82),(0x4dfee5d,0x86,0x82),(0x4dfee67,0x74,0x75),
                       (0x4dff3cf,0x4e,0x4f),(0x4dff45f,0x4e,0x4f),(0x4dff225,0x30,0x38),
                       (0x4dff523,0x10,0x11),(0x4dff5d1,0x68,0x60),(0x4dff75c,16,8)]:
        assert m.machine.read_code(pc,1)==bytes([old])
        trial = Publisher(im,{pc:new})
        trial.start(bounds)
        result = trial.publish(first)
        assert result!=ref,hex(pc)
        changes[hex(pc)] = [old,new,result[0],[[r for r,_ in col] for col in result[1][:2]],
                             result[1][2],result[2:]]
    return changes


def evidence(im):
    stats = Counter()
    m = Publisher(im)
    lines = []
    for i,(bounds,inputs) in enumerate(cases()):
        try:
            rows = check(m,bounds,inputs,stats)
        except Exception:
            print(i,hex(m.last),m.log[-5:])
            raise
        lines.append(json.dumps([bounds,rows],separators=(',',':'))+'\n')
    raw = ''.join(lines).encode()
    freeze('cases.jsonl',raw)
    print(len(lines),stats,flush=True)
    seed = startup.Startup(im)
    boots = startup.seed_rows(seed)
    frozen = ''.join(json.dumps(row,separators=(',',':'))+'\n' for row in boots).encode()
    freeze('startup.jsonl',frozen)
    seen = m.machine.seen | seed.machine.seen
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    ops,extents = {},{}
    context = [(0x5a6e1e0,0x5a6e260),(0x5a6e41d,0x5a6e43d),(0x5a6ea10,0x5a6ead6),
               (0x4f1ec10,0x4f1ec99),(0x4fc5d70,0x4fc5e73),(0x4fc5fc5,0x4fc5fcf),
               (0x5a63100,0x5a6311b),(0x5a631b6,0x5a63249),(0x5a63ae4,0x5a63b05),
               (0x2cc114f,0x2cc1157),(0x2cc2514,0x2cc2529),(0x2cc27bb,0x2cc281f),
               (0x25027ef,0x25027fe),(0x2502847,0x2502856),(0x25029a4,0x25029a9),
               (0x2cbc4a2,0x2cbc565),(0x2cb7761,0x2cb77d6),(0x2cb7858,0x2cb786d),
               (0x2cb7c52,0x2cb7c65),(0x2cb7d52,0x2cb7d67),(0x2cb7deb,0x2cb7e1f),
               (0x2cb7e64,0x2cb7e84),(0x2cb7ffe,0x2cb8083),(0x2cb9799,0x2cb9890),
               (0x2ad5020,0x2ad503a),(0x2ad517b,0x2ad5195),(0x2a92960,0x2a929ba)]
    for start in sorted({im.fde(pc)[0] for pc in seen.union(a for a,b in context)}):
        _,end = im.exact_fde(start)
        blob = m.machine.read_code(start,end-start)
        parts = list(md.disasm(blob,start))
        assert sum(op.size for op in parts)==len(blob)
        extents[hex(start)] = dict(end=hex(end),offset=im.offset(start),sha256=sha256(blob).hexdigest(),
                                   visited=sum(start<=pc<end for pc in seen))
        for op in parts:
            pc = op.address
            if pc in seen or any(a<=pc<=b for a,b in context):
                ops[hex(pc)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str,pc in seen]
                for mach in (m.machine,seed.machine):
                    if pc in mach.seen:
                        assert mach.cache[pc].size==op.size,hex(pc)
    assert len(seen)==sum(record[2] for record in ops.values())
    for pc,dst in [(0x5a6e42d,0x5a63100),(0x5a6ea10,0x4f122c0),(0x5a6ead6,0x4f1ec10),
                   (0x4f1ec99,0x4fc5d70),(0x4fc5e73,SEND),(0x4fc5fcf,SEND),
                   (0x4dff610,0x5ab1c00),(0x5ab1c7f,SWAP),(0x4f22494,0x4fbc5a0),
                   (0x4dff6aa,0x581aeb0)]:
        assert x.decode(m.machine.read_code,pc).target==dst
    assert m.machine.read_code(0x93b130,29)==b'run_node_send_execution_state'
    rel = im.relative()
    slots = {hex(slot):hex(rel[slot]) for slot in (0x64e74e8,0x64e74f0,0x64e74f8,0x64df588,0x64df590,0x64e1020,0x64e7470,0x64e74d8,0x64471b8,0x64e71d0)}
    assert rel[0x64e74f0]==PROJECT and rel[0x64df588]==0x635a7a0
    assert (rel[0x64e7470],rel[0x64e74d8],rel[0x64471b8],rel[0x64e71d0])==(
        0x595c600,0x5a81ed0,0x2a92960,0x5a6e1e0)
    locs = {}
    for slot in (0x64b8bf8,0x649cd28,0x649cd40,0x64b8648):
        path = m.machine.read_code(rel[slot],int.from_bytes(m.machine.read_code(slot+8,8),'little'))
        lc = m.machine.read_code(slot+16,8)
        locs[hex(slot)] = [path.decode(),int.from_bytes(lc[:4],'little'),int.from_bytes(lc[4:],'little')]
    return dict(target=x.SHA256,capstone=cs.__version__,plans=len(lines),stats=stats,
                cases_sha256=sha256(raw).hexdigest(),slots=slots,locations=locs,fdes=extents,instructions=ops,
                visited=len(seen),steps=m.machine.steps+seed.machine.steps,controls=controls(im)|startup.controls(im),
                starts=len(boots),startup_sha256=sha256(frozen).hexdigest())


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['plans'],result['starts'],'starts',result['visited'],'visited',
          result['steps'],'steps',len(result['controls']),'controls',result['locations'])
