# SPDX-License-Identifier: MIT
"""RE-012 #11361. Split a touched leaf below a populated parent."""
from pathlib import Path
from bisect import bisect_left

base_file = Path(__file__).resolve().parent.parent/'promote-http/promote.py'
prefix = base_file.read_text().split('\ndef audit(')[0]
exec(compile(prefix,str(base_file),'exec'))


def layout(width, index):
    global before, after, initial, nodes, pool, total
    # Five keys per ordinary child. The hot child straddles 43.
    initial = list(range(38,43))+list(range(70,76))
    low = list(range(38-index*6,38))
    high = list(range(76,76+6*(width-index)))
    separators = low[5::6]+high[::6]
    rows = [low[i:i+5] for i in range(0,len(low),6)]+[initial]
    rows += [high[i+1:i+6] for i in range(0,len(high),6)]
    children = [leaf+0x2000+512*j for j in range(width+1)]
    children[index] = leaf
    total = width*6+11
    before = {root:(separators,children)}
    before.update({p:(row,[]) for p,row in zip(children,rows)})
    after = before.copy()
    after[leaf] = (initial[:5]+[43],[])
    after[right] = (initial[6:],[])
    keys = sorted(separators+[70])
    edges = children[:index+1]+[right]+children[index+1:]
    pool = [(232,right)]
    after[root] = (keys,edges)
    nodes = set(before)|set(after)


def audit(mem,paid):
    plan = after if paid else before
    check(allocations == (pool if paid else []),'allocations')
    check(mem.read(tree+16,8) == total+bool(paid),'total')
    check(mem.read(tree,8) == root and mem.read(tree+8,8) == 1,'height')
    for ptr,(keys,edges) in plan.items():
        contents(mem,ptr,keys)
        for j,child in enumerate(edges):
            check(mem.read(ptr+232+j*8,8) == child,'edge')
            check(mem.read(child,8) == ptr and mem.read(child+228,2) == j,'parent')
    expected_moves = []
    if paid and not turn:
        expected_moves.append((128,520,100))
        keys,edges = before[root]
        rank = edges.index(leaf)
        tail = len(keys)-rank
        if tail:
            k = root-leaf+8+20*rank
            e = root-leaf+240+8*rank
            expected_moves.extend([(k,k+20,20*tail),(e,e+8,8*tail)])
    check(moves == expected_moves,'moves')
    expected = []
    if turn < count:
        for idx,key in enumerate([43,70,43,43]):
            node = root
            while True:
                keys,edges = (after if turn or idx else before)[node]
                pos = bisect_left(keys,key)
                expected.extend((key,node-leaf,j) for j in range(min(pos+1,len(keys))))
                if not edges or key in keys:
                    break
                node = edges[pos]
    check(searches == expected,'path')
    print('turn paid moves comparisons',turn,paid,moves,len(searches))


def populate(cpu,events):
    install(cpu,events)
    cpu.real.add(insert)
    mem = cpu.memory
    searches.clear()
    moves.clear()
    if not turn:
        allocations.clear()
        mem.put_bytes(tree,struct.pack('<3Q',root,1,total))
        for ptr,(keys,edges) in before.items():
            mem.put_bytes(ptr,bytes(328 if edges else 232))
            mem.put_bytes(ptr+8,packed(keys))
            mem.write(ptr+230,2,len(keys))
        for j,child in enumerate(before[root][1]):
            mem.write(root+232+j*8,8,child)
            mem.write(child,8,root)
            mem.write(child+228,2,j)
    mem.statics.update({slot:slot,copy_slot:copy_slot,0x64df480:0x6355830})

    def allocate(m):
        size,dst = pool[len(allocations)]
        check(m.regs[x.RDI] == size,'size')
        allocations.append((size,dst))
        mem.put_bytes(dst,b'\xa5'*size)
        m.regs[x.RAX] = dst

    def compare(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        ptr, = (p for p in nodes if src-p in range(8,228,20))
        lhs,rhs = mem.bytes_at(dst,n),mem.bytes_at(src,n)
        check(n == 20 and lhs in (d.key(43),d.key(70)),'key')
        searches.append((lhs[-1],ptr-leaf,(src-ptr-8)//20))
        m.regs[x.RAX] = ((lhs>rhs)-(lhs<rhs)) & 0xffffffff

    def move(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        for addr in (src,dst):
            check(any(p+8 <= addr <= addr+n <= p+328 for p in nodes),'span')
        moves.append((src-leaf,dst-leaf,n))
        mem.put_bytes(dst,mem.bytes_at(src,n))
        m.regs[x.RAX] = dst

    cpu.slots.update({slot:move,copy_slot:move,0x64dfb50:compare,0x6355830:allocate})


def run(width,index):
    global start,held,count,query,head
    layout(width,index)
    print('parent width / edge',width,index)
    for i,(start,held,count,query) in enumerate(tests):
        head = 3*(i%2)
        body,payload,path,steps = ctx['project'](query)
        check(body == env['ns']['lines'][i],'body')
        print('PASS',tests[i],head,payload.hex(),steps,body.decode())


env['install'] = populate
ctx['env']['configure'] = configure
patches = None
for width,index in [(1,0),(1,1)]+[(10,j) for j in range(7)]:
    run(width,index)
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])


def reject(va,old,new,reason):
    global patches
    check(a.raw(va,1)[0] == old,'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as exc:
        check(str(exc) == reason,str(exc))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
    finally:
        patches = None


layout(10,0)
reject(0x3506bdf,228,226,'parent')
reject(0x3506c0e,228,226,'parent')
reject(0x3506c4d,228,226,'parent')
