"""Receiver, publishing and disposal checks for a shared #115 replay queue."""
import json
import sys
from collections import Counter
from hashlib import sha256
from random import Random
from queue115 import (x, cs, HERE, Pipe, Q, COUNT, SEG, DATA, STATE, RECV,
                      PUSH, POP, LAST, END, TX, BLOCK, DROP)


def plans():
    rng = Random(581)
    for n in (0,1,2,3,15,16,17,30,31,32,33,62,63,64,65,95,96,97,128,129,511,1024,1025):
        rows = ''.join(rng.choice('bt') for _ in range(n))
        yield rows+'s'+'r'*n+'n'
        yield rows+'r'*(n//2)+'ctb'
        yield ''.join(k+'r' for k in rows)+'sn'
    for n in range(1,41):
        size = 0
        plan = ''
        for _ in range(3*n):
            c = rng.choice('tbr' if size else 'tb')
            size += -1 if c=='r' else 1
            plan += c
        yield plan+'s'+'r'*size+'n'


def schedule(m,plan,stats):
    m.start()
    first = count = 0
    closed = False
    pending = []
    for c in plan:
        if c in 'tb':
            ok = m.send(count,c=='t')
            assert ok!=closed
            if not ok:
                assert m.r(DATA+count*256+192,8)==1
                if c=='b':
                    assert m.r(DATA+count*256,8)==1
            count += 1
        elif c=='r':
            assert m.receive()==first
            first += 1
        elif c=='s':
            m.finish()
            assert m.r(Q+0x1c8,8)==0
        elif c=='n':
            assert m.receive() is None
        elif c=='c':
            m.close()
            closed = True
            assert m.r(Q+0x1c0,8)==1
            for i in range(first,count):
                assert m.r(DATA+i*256+192,8)==1
            stats['disposed'] += count-first
        else:
            raise ValueError(c)
        stats[c] += 1
        n = m.r(COUNT+16,8)
        if not closed:
            assert m.r(Q+0x1c0,8)==2*n==2*(count-first)
            assert m.r(Q+0x1b0,8)==first
        pending.append(None if closed else n)
    stats['allocations'] += m.mallocs
    return [plan,pending,m.trace]


def retry(m,producer):
    cases = []
    for when in ('register','park'):
        for event in 'tbs':
            m.start()
            producer.start()
            producer.memory.heap = m.memory.heap
            producer.first = m.first
            producer.top += 0x100000
            def act():
                if event=='s':
                    producer.finish()
                else:
                    assert producer.send(0,event=='t')
            m.meet = when,act
            answer = m.receive()
            assert m.meet is None and answer==(None if event=='s' else 0)
            assert m.trace==('RWR' if when=='register' else 'RWRPR')
            assert m.r(COUNT+16,8)==m.r(Q+0x1c0,8)==0
            cases.append([when,event,m.trace,answer])
    m.start()
    m.w(Q+0x1b8,1,1)
    m.w(Q+0x1c0,8,1)
    assert m.receive() is None and m.trace=='RWR'
    cases.append(['before','receiver closed',m.trace,None])
    return cases


def mutations(im):
    def changed(pc,offset,value):
        m = Pipe(im,{pc+offset:value})
        m.start()
        return m
    out = {}
    for pc in (0x5a81990,0x5a88983,0x5ab71ad):
        width = 6 if pc==0x5a88983 else 5
        m = changed(pc,width-1,8)
        m.send(0,pc!=0x5a81990)
        if pc==0x5ab71ad:
            assert m.receive()==0
        out[hex(pc)] = [m.r(COUNT+8,8),m.r(COUNT+16,8)]
        assert out[hex(pc)]==([0,1] if pc==0x5ab71ad else [2,0])
    m = changed(0x581a27d,2,15)
    for i in range(17):
        assert m.send(i,True)
    seq = [m.receive() for i in range(17)]
    assert seq==list(range(16))+[0]
    out['0x581a27d'] = seq
    m = changed(0x5ab7030,8,1)
    assert m.send(0,True) and m.receive()==0
    assert m.r(Q+0x1c0,8)==1 and not m.send(1,False)
    out['0x5ab7030'] = 'permit 1 after receive, next block fails'
    m = changed(0x5aab4e3,8,0)
    m.close()
    assert m.send(0,True)
    out['0x5aab4e3'] = 'later transaction accepted'
    return out


def freeze(name,data):
    f = HERE/name
    if sys.argv[1:]==['--write']:
        f.write_bytes(data)
    assert f.read_bytes()==data


def evidence(im):
    m,producer = Pipe(im),Pipe(im)
    stats = Counter()
    lines = []
    for i,plan in enumerate(dict.fromkeys(plans())):
        try:
            lines.append(json.dumps(schedule(m,plan,stats),separators=(',',':'))+'\n')
        except Exception:
            print('case',i,hex(m.last),m.trace[-18:])
            raise
    raw = ''.join(lines).encode()
    freeze('inbox.jsonl',raw)
    retries = retry(m,producer)
    seen = m.machine.seen | producer.machine.seen
    ops,extents = {},{}
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    for start in sorted({im.fde(pc)[0] for pc in seen}|{0x5a6e1e0}):
        _,end = im.exact_fde(start)
        blob = m.machine.read_code(start,end-start)
        extents[hex(start)] = dict(end=hex(end),offset=im.offset(start),sha256=sha256(blob).hexdigest(),
                                   visited=sum(start<=pc<end for pc in seen))
        parts = list(md.disasm(blob,start))
        assert sum(op.size for op in parts)==len(blob)
        for op in parts:
            pc = op.address
            if pc in seen or 0x5a6e318<=pc<=0x5a6e34e or 0x5a70087<=pc<=0x5a700ba:
                ops[hex(pc)] = [op.bytes.hex(),op.mnemonic+' '+op.op_str,pc in seen]
                for mach in (m.machine,producer.machine):
                    if pc in mach.seen:
                        assert mach.cache[pc].size==op.size
    assert len(seen)==sum(op[2] for op in ops.values())
    for pc,target in [(0x5a6e328,RECV),(0x5a6e335,0x5a70087),(0x5a700a4,DROP),
                      (0x5ab6f81,POP),(0x5ab6fba,POP),(0x5a819e7,PUSH),
                      (0x5a889db,PUSH),(0x5a3a1fc,END)]:
        assert x.decode(m.machine.read_code,pc).target==target
    rel = im.relative()
    slots = {hex(slot):hex(rel[slot]) for slot in (0x64e0518,0x64e01e8,0x64b91c0,0x64e71d0)}
    assert rel[0x64b91c0]==0x5a82670 and rel[0x64e71d0]==0x5a6e1e0
    return dict(target=x.SHA256,capstone=cs.__version__,plans=len(lines),stats=stats,retries=retries,
                cases_sha256=sha256(raw).hexdigest(),slots=slots,fdes=extents,instructions=ops,
                visited=len(seen),steps=m.machine.steps+producer.machine.steps,controls=mutations(im))


if __name__=='__main__':
    result = evidence(x.load_image())
    freeze('records.json',(json.dumps(result,indent=2)+'\n').encode())
    print(x.SHA256,result['plans'],result['stats'],result['visited'],'visited',
          result['steps'],'steps',len(result['controls']),'controls')
