"""Check post-apply peer views, locks, cadence and send outcomes on #115."""
from collections import Counter
from hashlib import sha256
from random import Random
import capstone as cs
import importlib.util
import json,sys
from refresh115 import Refresh, x, HERE, SECOND, CLOCK, GATE, RELOAD, BUILD, FILTER, key, IP

spec = importlib.util.spec_from_file_location('ip_expected',
          HERE.parent/'RE-012-node115-gossip-computed-ips'/'verify.py')
ips = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ips)
A,B,C,D = ips.A,ips.B,ips.C,ips.D
PAIRS = ips.PAIRS[:3]
BASE = 86390*SECOND+9


def sample(sets,chain,local):
    k = sets[ips.stake.SLOTS[chain]][0]
    p = PAIRS[0][1]
    table = [[p,1]]
    rows = [[A,C,PAIRS[0][0]],[B,D,'198.51.100.1'],[k,A,'198.51.100.2']]
    current = [None,[[A,3],[B,4]]]
    def call(t,ex=(),other=(),new=None,change=None):
        entries = [r[:] for r in rows]
        if change:
            entries[change[0]][change[1]] = change[2]
        return [chain,BASE+t,entries,1,current,list(ex),list(other),new,bool(t%2)]
    return [local,PAIRS,[],[
        call(0,new=table),call(0,new=[]),call(-1,new=[]),call(30*SECOND-1,[8]),
        call(30*SECOND,[8],[9],[]),call(30*SECOND+1,[8],[9],None),
        call(30*SECOND+2,[8],[9],None,(2,1,B)),
        call(30*SECOND+3,[8],[9],None,(0,2,'198.51.100.7')),
        call(60*SECOND+1,[8],[9],[[p,0]]),call(60*SECOND+2,[8],[9],[[p,0]]),
        call(60*SECOND+3,[8],[9],table),call(91*SECOND,new=table)]]


def plans(sets):
    rng = Random(0x4dfe6d0)
    for chain in (1,2,3):
        for local in (A,C,None):
            yield sample(sets,chain,local)
        for n in (0,1,11,12,63,64,65,77):
            rows = [[key(i+31).hex(),key(i+101).hex(),'192.0.2.'+str(i+1)] for i in range(n)]
            current = [None,[[a,10] for a,_,_ in rows]]
            rules = [[ip,1] for _,_,ip in rows]
            attempts = []
            for i in range(4):
                entries = [r[:] for r in rows]
                if i==2 and n:
                    entries[-1][2] = '203.0.113.2'
                attempts.append([chain,BASE+i,entries,n,current,list(range(18)),[4],[],bool(i%2)])
            attempts[0][7] = None
            yield [A,[],rules,attempts]
        for _ in range(4):
            clock = BASE
            calls = []
            for i in range(8):
                clock += rng.choice([-1,1,SECOND,30*SECOND,30*SECOND+1])
                q = ips.fixture(sets,chain)
                table = [[a, rng.randrange(2)] for pair in PAIRS for a in pair if rng.randrange(2)]
                calls.append([chain,clock,q[2],rng.choice([None,2]),q[4],
                              [rng.randrange(4)],list(range(rng.randrange(3))),
                              table if rng.randrange(2) else None,bool(rng.randrange(2))])
            yield [C,PAIRS,[],calls]


def expected(plan,sets,stats):
    local,pairs,rules,calls = plan
    view = [[],[],[],[]]
    last = None
    output = []
    for i,(chain,t,entries,head,current,excluded,other,new,closed) in enumerate(calls):
        events,report_flag,queries,answers,notice = [],None,[],[],None
        if local:
            events.append('now')
            due = last is None or t>last+30*SECOND
            if last is not None:
                stats['equal'] += int(t==last+30*SECOND)
                stats['rollback'] += int(t<last)
            if due:
                events.append('reload')
                last = t
                if new is not None:
                    rules = new
                else:
                    stats['reload_unchanged'] += 1
            report_flag = int(due)
            events.extend(['build','filter'])
            q = [chain,local,entries,head,current,[],0,excluded,other,pairs,rules,0,due]
            _,next_view,queries,answers,_,notice = ips.expected(q,sets,Counter())
            for field,a,b in zip(('map','excluded','main','other'),view,next_view):
                events.append(field)
                if a!=b:
                    events.append('replace')
                    stats['difference_'+field] += 1
                    stats['changed_between_checks'] += int(not due)
                    stats['changed_on_failed_send'] += int(closed)
                    break
            else:
                events.append('discard')
            view = next_view
        else:
            stats['nv'] += 1
        events.append('schedule')
        stats.update(events)
        stats['queries'] += len(queries)
        stats['reports'] += int(notice is not None)
        stats['closed'] += int(closed)
        output.append([events,last,report_flag,queries,answers,notice,view,i,int(not closed)])
    return output


def run(m,plan):
    m.setup(*plan[:3])
    return [m.attempt(i,q) for i,q in enumerate(plan[3])]


def controls(im,sets):
    changes = {}
    q = sample(sets,3,C)
    q[-1] = q[-1][:6]
    original = expected(q,sets,Counter())
    for pc,old,new in [(0x4dfe774,0x74,0x75),(0x154cfb4,0x72,0x76),
                       (0x154cfac,0x75,0x74),(0x4dfe896,0x84,0x85),
                       (0x4fc7a92,0x74,0x75),(0x4fc7aa6,0x74,0x75),
                       (0x4fc7aba,0x74,0x75),(0x4fc7ad5,1,0)]:
        assert im.blob[im.offset(pc)]==old
        m = Refresh(im,{pc:new})
        m.init_keys()
        result = run(m,q)
        assert result!=original,hex(pc)
        changes[hex(pc)] = [old,new,result]
    return dict(plan=q,original=original,changed=changes)


def mixed(m):
    from refresh115 import VIEW,words
    tree,ring = VIEW+0x1000,VIEW+0x1400
    a,b = VIEW+0x6b0,VIEW+0x800
    m.start([0,0])
    m.w(VIEW+0x6a8,8,16)
    m.events = []
    rows = []
    for n in (1,2,5,11):
        for diff in (None,0,23):
            m.put(a,words(1<<63,tree,0,n))
            m.put(b,words(n+1,ring,n,n))
            m.put(tree,words(0))
            m.w(tree+0x112,2,n)
            for i in range(n):
                ip = IP(f'192.0.2.{i+1}').packed
                m.put(tree+8+20*i,key(i))
                m.put(tree+0xe4+4*i,ip)
                item = bytearray(key(i)+ip)
                if diff is not None and i==n-1:
                    item[diff] ^= 1
                m.put(ring+24*((n+i)%(n+1)),bytes(item))
            ok = m.machine.run(0x4e06630,{x.RDI:a,x.RSI:b})&255
            assert ok==int(diff is None)
            rows.append([n,diff,ok])
    return rows


def freeze(name,data):
    f = HERE/name
    if sys.argv[1:]==['--write']:
        f.write_bytes(data)
    assert f.read_bytes()==data


def evidence(im):
    m = Refresh(im)
    sets = m.init_keys()
    stats,lines = Counter(),[]
    for i,plan in enumerate(plans(sets)):
        try:
            result = run(m,plan)
            for j,(o,e) in enumerate(zip(result,expected(plan,sets,stats),strict=True)):
                assert o==e,(i,j,o,e)
        except Exception:
            print(i,hex(m.last),m.log[-3:])
            raise
        lines.append(json.dumps([plan,result],separators=(',',':'), sort_keys=True)+'\n')
    print(len(lines),stats,flush=True)
    cross = mixed(m)
    raw = ''.join(lines).encode()
    freeze('cases.jsonl',raw)
    seen = m.machine.seen-{0x5b2b26e,0x4dff75d}
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    ops,extents = {},{}
    for start in sorted({im.fde(pc)[0] for pc in seen}):
        _,end = im.exact_fde(start)
        blob = m.machine.read_code(start,end-start)
        extents[hex(start)] = dict(end=hex(end),offset=im.offset(start),sha256=sha256(blob).hexdigest(),
                                   visited=sum(start<=pc<end for pc in seen))
        parts = list(md.disasm(blob,start))
        assert sum(op.size for op in parts)==len(blob),hex(start)
        for op in parts:
            pc = op.address
            if pc in seen:
                ops[hex(pc)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str]
                assert m.machine.cache[pc].size==op.size,hex(pc)
    assert len(seen)==len(ops)
    for pc,dst in [(0x4dfe7ad,0x4f207d0),(0x4f2085a,0x4fcb120),(0x4fcb2c0,RELOAD),
                   (0x4dfe88e,0x4f1a940),(0x4f1a9c9,0x4fc7980),(0x4fc7a88,0x4e06630),
                   (0x4fc7a9f,0x52409f0),(0x4fc7ab3,0x52409f0),(0x4fc7aca,0x52409f0),
                   (0x4dfe947,0x4f1cfb0),(0x4f1d03e,0x4fca680),(0x4fca874,0x4f33ea0),
                   (0x4dfe996,0x4df7d90)]:
        assert pc in seen and x.decode(m.machine.read_code,pc).target==dst,hex(pc)
    rel,slots = im.relative(),{}
    for addr,slot,dest in [(0x4dfe756,0x64e0990,CLOCK),(0x4dfe762,0x64e0008,GATE),
                           (0x154ce88,0x64e0f70,0x15ed960),(0x154cee3,0x64e0f78,0x162a9a0),
                           (0x154cf4f,0x64e0aa0,0x16290d0),
                           (0x4dfe807,0x64e5bf0,BUILD),(0x4dfe821,0x64e7408,FILTER)]:
        blob = bytes.fromhex(ops[hex(addr)][0])
        assert blob[:2]==b'\xff\x15' and addr+6+int.from_bytes(blob[2:],'little',signed=True)==slot
        assert rel[slot]==dest and (dest in seen or dest==CLOCK)
        slots[hex(slot)] = hex(dest)
    labels = {}
    for va,n in [(0x9172f2,25),(0x91730b,18),(0x91731d,19),(0x93ec53,34)]:
        pos = im.offset(va)
        labels[hex(va)] = im.blob[pos:pos+n].decode()
    return dict(target=x.SHA256,capstone=cs.__version__,plans=len(lines),stats=stats,
                cases_sha256=sha256(raw).hexdigest(),slots=slots,labels=labels,mixed=cross,
                fdes=extents,instructions=ops,visited=len(seen),steps=m.machine.steps,
                controls=controls(im,sets))


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2, sort_keys=True)+'\n').encode())
    print(x.SHA256,result['visited'],'visited',result['steps'],'steps',
          len(result['controls']['changed']),'controls')
