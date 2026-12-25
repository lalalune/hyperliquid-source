# SPDX-License-Identifier: MIT
"""RE-012 i11361. Root growth during weighted settlement."""
from pathlib import Path
import subprocess

prior = Path(__file__).resolve().parent.parent/'split-http/split.py'
src = prior.read_text().split("\nenv['install'] =")[0]
anchor = "check(mem.read(tree+16,8) == 2,'touched')"
assert src.count(anchor) == 1
exec(compile(src.replace(anchor,"audit(mem,paid)"),str(prior),'exec'))
insert = 0x3506430
right,root = leaf+512,leaf+1024
copies,allocs,reads = [],[],[]
for slot,name in [(0x64df508,'memcpy'),(0x64df568,'memmove')]:
    line, = (s for s in subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],
                                                text=True).splitlines() if s.startswith(f'{slot:016x} '))
    check(name+'@GLIBC' in line,'import')
    print(line)


def packed(keys):
    return b''.join(map(d.key,keys))


def audit(mem,paid):
    check(mem.read(tree+16,8) == 11+2*bool(paid),'size')
    check(mem.read(tree,8) == (root if paid else leaf),'root')
    check(mem.read(tree+8,8) == bool(paid),'height')
    check(allocs == ([232,328] if paid else []),'allocations')
    pivot = initial[mid]
    rows = {leaf:initial}
    if paid:
        keys = sorted(initial+[43,70])
        rows = {root:[pivot],leaf:[k for k in keys if k<pivot],right:[k for k in keys if k>pivot]}
        for i,node in enumerate([leaf,right]):
            check(mem.read(root+232+8*i,8) == node,'edge')
            check(mem.read(node,8) == root and mem.read(node+228,2) == i,'backlink')
        check(copies[0] == (20*(mid+1)+8,8,20*(10-mid)),'copy')
        if turn and count == 2:
            check(all((q,node) in reads for q in [43,70] for node in
                      [root,leaf if q<pivot else right]),'descent')
    for node,keys in rows.items():
        check(mem.read(node+230,2) == len(keys),'length')
        check(mem.bytes_at(node+8,len(keys)*20) == packed(keys),'keys')
    print('rank/rows/allocations/transfers/search',rank,list(rows.values()),allocs,copies,
          [(q,node-leaf) for q,node in reads])


def full(cpu,events):
    install(cpu,events)
    mem = cpu.memory
    cpu.real.add(insert)
    reads.clear()
    if not turn:
        copies.clear()
        allocs.clear()
        mem.put_bytes(tree,struct.pack('<3Q',leaf,0,11))
        mem.put_bytes(leaf,bytes(8)+packed(initial)+struct.pack('<HH',0,11))
    mem.statics[0x64df480] = 0x6355830
    for slot in [0x64df508,0x64df568]:
        mem.statics[slot] = slot

    def alloc(m):
        size = m.regs[x.RDI]
        check(size == [232,328][len(allocs)],'allocation')
        addr = [right,root][len(allocs)]
        mem.put_bytes(addr,bytes([165])*size)
        allocs.append(size)
        m.regs[x.RAX] = addr

    def compare(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        node,off = divmod(src-leaf,512)
        addr = leaf+node*512
        check(n == 20 and node in range(3) and off in range(8,8+20*mem.read(addr+230,2),20),'memcmp')
        l,r = mem.bytes_at(dst,n),mem.bytes_at(src,n)
        q = {d.key(k):k for k in [43,70]}[l]
        if not reads or reads[-1] != (q,addr):
            reads.append((q,addr))
        m.regs[x.RAX] = ((l>r)-(l<r)) & 0xffffffff

    def transfer(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        check(n%20 == 0 and 0<n<=220,'bytes')
        check(all(any(base+8<=ptr<=base+228-n for base in [leaf,right])
                  for ptr in [src,dst]),'bounds')
        copies.append(((src-leaf)%512,(dst-leaf)%512,n))
        mem.put_bytes(dst,mem.bytes_at(src,n))
        m.regs[x.RAX] = dst

    cpu.slots.update({0x6355830:alloc,0x64dfb50:compare,0x64df508:transfer,0x64df568:transfer})


env['install'] = full
ctx['env']['configure'] = configure
patches = None
for i,(start,held,count,query) in enumerate(tests):
    head = 3*(i%2)
    rank,mid = [(2,4),(5,5),(6,5),(8,6)][i%4]
    initial = list(range(1,rank+1))+list(range(51,62-rank))
    body,payload,path,steps = ctx['project'](query)
    check(body == env['ns']['lines'][i],'body')
    print('PASS',tests[i],head,payload.hex(),steps,body.decode())
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])
for va,old,new,reason in [(0x35065aa,20,0,'copy'),(0x3506a24,72,64,'allocation'),
                          (0x3506ac2,228,226,'backlink')]:
    check(a.raw(va,1)[0] == old,'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason,str(e))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
