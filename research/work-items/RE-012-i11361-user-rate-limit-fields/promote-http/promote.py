# SPDX-License-Identifier: MIT
"""RE-012 #11361. Split a full touched set at every insertion rank."""
from pathlib import Path
import subprocess

prior = Path(__file__).resolve().parent.parent/'split-http/split.py'
src = prior.read_text().split("\nenv['install'] =")[0]
assert src.count("check(mem.read(tree+16,8) == 2,'touched')") == 1
src = src.replace("check(mem.read(tree+16,8) == 2,'touched')","audit(mem,paid)")
exec(compile(src,str(prior),'exec'))
insert = 0x3506430
slot = 0x64df568
line, = (s for s in subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],
                                            text=True).splitlines() if s.startswith(f'{slot:016x} '))
check('memmove@GLIBC' in line,'import')
print(line)
copy_slot = 0x64df508
line, = (s for s in subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],
                                            text=True).splitlines() if s.startswith(f'{copy_slot:016x} '))
check('memcpy@GLIBC' in line,'import')
print(line)
right,root = leaf+512,leaf+1024
nodes = {leaf:'L',right:'R',root:'P'}
allocations, searches, moves = [], [], []


def packed(keys):
    return b''.join(map(d.key,keys))


def contents(mem,node,keys):
    check(mem.read(node+230,2) == len(keys),'length')
    check(mem.bytes_at(node+8,len(keys)*20) == packed(keys),'keys')


def audit(mem,paid):
    check(mem.read(tree+16,8) == len(initial)+int(bool(paid)),'total')
    check(allocations == ([232,328] if paid else []),'allocations')
    if paid:
        check(mem.read(tree,8) == root and mem.read(tree+8,8) == 1,'height')
        contents(mem,root,[pivot])
        for j,node in enumerate((leaf,right)):
            check(mem.read(root+232+8*j,8) == node,'child')
            check(mem.read(node,8) == root and mem.read(node+228,2) == j,'parent')
        keys = sorted(initial+[incoming])
        contents(mem,leaf,[k for k in keys if k < pivot])
        contents(mem,right,[k for k in keys if k > pivot])
    else:
        check(mem.read(tree,8) == leaf and mem.read(tree+8,8) == 0,'refusal')
        contents(mem,leaf,initial)
    expected = []
    if turn < count:
        split = bool(turn)
        for key in (43,70,43,43):
            side,rows = 'L',initial
            if split:
                expected.append(f'{key}P0')
                if key == pivot:
                    continue
                side = 'L' if key < pivot else 'R'
                rows = [v for v in keys if (v < pivot) == (key < pivot) and v != pivot]
            for index,v in enumerate(rows):
                expected.append(f'{key}{side}{index}')
                if v >= key:
                    break
            split |= key == incoming
    check(expected == searches,'search path')
    print('rank pivot paid allocations moves lookups',rank,pivot,paid,allocations,moves,searches)


def populated(cpu,events):
    install(cpu,events)
    mem = cpu.memory
    cpu.real.add(insert)
    searches.clear()
    if not turn:
        allocations.clear()
        moves.clear()
        mem.put_bytes(tree,struct.pack('<3Q',leaf,0,len(initial)))
        mem.put_bytes(leaf,bytes(232))
        mem.put_bytes(leaf+8,packed(initial))
        mem.write(leaf+230,2,len(initial))
    mem.statics.update({slot:slot,copy_slot:copy_slot,0x64df480:0x6355830})

    def alloc(m):
        n = m.regs[x.RDI]
        check(len(allocations)<2 and n == (328 if allocations else 232),'size')
        dst = root if allocations else right
        mem.put_bytes(dst,b'\xa5'*n)
        allocations.append(n)
        m.regs[x.RAX] = dst

    def compare(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        node, = (p for p in nodes if src-p in range(8,228,20))
        left,right_key = mem.bytes_at(dst,n),mem.bytes_at(src,n)
        check(n == 20 and left in (d.key(43),d.key(70)),'lookup')
        searches.append(('43' if left == d.key(43) else '70')+nodes[node]+str((src-node-8)//20))
        m.regs[x.RAX] = ((left > right_key)-(left < right_key)) & 0xffffffff

    def move(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        check(0 <= n <= 220 and n%20 == 0,'span')
        if dst == right+8 and src < right:
            check(src == leaf+28+20*initial.index(pivot) and n == (10-initial.index(pivot))*20,'copy')
        else:
            check(dst == src+20,'shift')
        moves.append((src-leaf,dst-leaf,n))
        mem.put_bytes(dst,mem.bytes_at(src,n))
        m.regs[x.RAX] = dst

    cpu.slots.update({slot:move,copy_slot:move,0x64dfb50:compare,0x6355830:alloc})


env['install'] = populated
ctx['env']['configure'] = configure
patches = None
for rank in range(12):
    incoming = 70 if rank == 11 else 43
    initial = list(range(1,rank+1))+list(range(70,81-rank))
    if rank == 11:
        initial[-1] = 43
    pivot = initial[4 if rank < 5 else 5 if rank <= 6 else 6]
    print('initial',initial,'incoming',incoming)
    for i,(start,held,count,query) in enumerate(tests):
        head = 3*(i%2)
        body,payload,path,steps = ctx['project'](query)
        check(body == env['ns']['lines'][i],'body')
        print('PASS',tests[i],head,payload.hex(),steps,body.decode())
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])
for va,old,new,reason in [(0x3506533,232,224,'size'),
                          (0x3506a24,72,64,'size'),
                          (0x3506ac2,228,226,'parent')]:
    check(a.raw(va,1)[0] == old,'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason,str(e))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
