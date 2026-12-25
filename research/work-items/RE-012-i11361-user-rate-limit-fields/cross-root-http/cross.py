# SPDX-License-Identifier: MIT
"""RE-012 #11361. Observe both split returns during a single settlement."""
from pathlib import Path
from bisect import bisect_left

base = Path(__file__).resolve().parent.parent/'root-growth-http/growth.py'
context = dict(__file__=str(base))
exec(compile(base.read_text().split("\nenv['install'] = full")[0],str(base),'exec'),context)
globals().update({k:v for k,v in context.items() if not k.startswith('__')})
branch,top,credit_right = (leaf+512*i for i in (3,4,5))
edges = [leaf+8192+512*i for i in range(12)]
edges[4] = leaf
credit = edges[5]
initial = list(range(30,38))+[51,52,53]
seps = [11,17,23,29,60,80,100,120,140,160,180]
rows = [list(range(k-5,k)) for k in seps[:4]]+[initial,list(range(61,70))+[71,72]]
rows += [list(range(k+1,k+6)) for k in seps[5:]]
before = {root:(seps,edges)}
before.update({ptr:(row,[]) for ptr,row in zip(edges,rows,strict=True)})
debit = {**before,root:(seps[:4]+[36],edges[:5]+[right]),
         leaf:(initial[:6],[]),right:([37,43,51,52,53],[]),
         top:([60],[root,branch]),branch:(seps[5:],edges[5:])}
settled = {**debit,branch:([67]+seps[5:],[credit,credit_right]+edges[6:]),
           credit:(list(range(61,67)),[]),credit_right:([68,69,70,71,72],[])}
pool = [(232,right),(328,branch),(328,top),(232,credit_right)]
transfers = [(148,520,80),(540,560,60),(1132,1544,120),(1296,1768,56),
             (10900,2568,80),(2608,2628,40),(1544,1564,120),(1776,1784,48)]
returns = []


def snapshot(mem,plan):
    addr = top if top in plan else root
    check(mem.read(tree,8) == addr and mem.read(tree+8,8) == 1+(addr == top),'height')
    for ptr,(keys,children) in plan.items():
        check(mem.read(ptr+230,2) == len(keys),'length')
        check(mem.bytes_at(ptr+8,20*len(keys)) == packed(keys),'keys')
        for i,child in enumerate(children):
            check(mem.read(ptr+232+i*8,8) == child,'edge')
            check(mem.read(child,8) == ptr and mem.read(child+228,2) == i,'parent')
    print('tree',addr-leaf,[(p-leaf,k,[c-leaf for c in children])
                           for p,(k,children) in plan.items() if children or p in (leaf,right,credit,credit_right)])


def audit(mem,paid):
    turn = context['turn']
    snapshot(mem,settled if paid else before)
    check(mem.read(tree+16,8) == 83+2*bool(paid),'size')
    check(allocs == (pool if paid else []),'pool')
    check(returns == ([3,4] if paid else []),'split returns')
    check(copies == (transfers if paid else []),'transfers')
    expected = []
    if turn < context['count']:
        for j,q in enumerate((43,70,43,43)):
            plan = settled if turn or j>1 else (before,debit)[j]
            node = top if top in plan else root
            while True:
                keys,children = plan[node]
                pos = bisect_left(keys,q)
                expected.extend((q,node-leaf,i) for i in range(min(pos+1,len(keys))))
                if not children or q in keys:
                    break
                node = children[pos]
    check(reads == expected,'descent')
    print('attempt/allocations/copies/search',turn,[(n,p-leaf) for n,p in allocs],copies,reads)


def install_pair(cpu,events):
    full(cpu,events)
    mem = cpu.memory
    if not context['turn']:
        returns.clear()
        mem.put_bytes(tree,struct.pack('<3Q',root,1,83))
        for ptr,(keys,children) in before.items():
            mem.put_bytes(ptr,bytes(8)+packed(keys).ljust(220,b'\xa5')+struct.pack('<HH',0,len(keys)))
            if children:
                mem.put_bytes(ptr+232,struct.pack('<12Q',*children))
        for i,child in enumerate(edges):
            mem.write(child,8,root)
            mem.write(child+228,2,i)

    def allocate(m):
        size,addr = pool[len(allocs)]
        check(m.regs[x.RDI] == size,'allocation')
        mem.put_bytes(addr,bytes([165])*size)
        allocs.append((size,addr))
        m.regs[x.RAX] = addr

    def compare(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        ptr = src-(src-leaf)%512
        check(n == 20 and ptr in settled and src-ptr in range(8,8+20*mem.read(ptr+230,2),20),'compare')
        l,r = mem.bytes_at(dst,n),mem.bytes_at(src,n)
        reads.append(({d.key(q):q for q in [43,70]}[l],ptr-leaf,(src-ptr-8)//20))
        m.regs[x.RAX] = ((l>r)-(l<r)) & 0xffffffff

    def move(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        if src == branch+240:
            check(n == 48,'pointer bytes')
        copies.append((src-leaf,dst-leaf,n))
        mem.put_bytes(dst,mem.bytes_at(src,n))
        m.regs[x.RAX] = dst

    cpu.slots.update({0x6355830:allocate,0x64dfb50:compare,0x64df508:move,0x64df568:move})
    step = cpu.step
    def observe(ins):
        pc = step(ins)
        if pc == 0x3709018:
            check(mem.read(tree+16,8) == 83+len(returns),'pre-increment')
            snapshot(mem,(debit,settled)[len(returns)])
            returns.append(len(allocs))
        return pc
    cpu.step = observe


def run(mutations):
    context.update(initial=initial,audit=audit,patches=None)
    env['install'] = install_pair
    ctx['env']['configure'] = configure
    for i,(start,held,count,query) in enumerate(tests):
        context.update(start=start,held=held,count=count,query=query,head=3*(i%2))
        body,payload,path,steps = ctx['project'](query)
        check(body == env['ns']['lines'][i],'body')
        print('PASS',tests[i],context['head'],payload.hex(),steps,body.decode())
    b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])
    for va,old,new,reason in mutations:
        check(a.raw(va,1)[0] == old,'anchor')
        context['patches'] = {va:new}
        try:
            ctx['project'](query)
        except ValueError as e:
            check(str(e) == reason,str(e))
            print('REJECT %x %x -> %x' % (va,old,new),reason)
        else:
            raise AssertionError('mutation')


if __name__ == '__main__':
    run([(0x3506731,72,64,'allocation'),(0x3506848,228,226,'keys'),(0x3506b5c,3,2,'pointer bytes')])
