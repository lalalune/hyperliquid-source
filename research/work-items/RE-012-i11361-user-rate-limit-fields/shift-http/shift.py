# SPDX-License-Identifier: MIT
"""RE-012 #11361. Insert both weighted settlement keys into a populated leaf."""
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
initial = [1,42,44,60,69,71,72,73,74]
moves = []


def packed(keys):
    return b''.join(map(d.key,keys))


def audit(mem,paid):
    keys = sorted(initial+([43,70] if paid else []))
    check(mem.read(tree,8) == leaf and mem.read(tree+8,8) == 0,'root')
    check(mem.read(tree+16,8) == mem.read(leaf+230,2) == len(keys),'counts')
    check(mem.bytes_at(leaf+8,220) == packed(keys).ljust(220,b'\xa5'),'order')
    check(moves == ([(48,68,140),(128,148,80)] if paid else []),'moves')
    print('ordered keys/moves',keys,moves)


def populated(cpu,events):
    install(cpu,events)
    mem = cpu.memory
    cpu.real.add(insert)
    if not turn:
        moves.clear()
        mem.put_bytes(tree,struct.pack('<3Q',leaf,0,len(initial)))
        mem.put_bytes(leaf+8,packed(initial).ljust(220,b'\xa5'))
        mem.write(leaf+230,2,len(initial))
    mem.statics[slot] = slot

    def compare(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        check(n == 20 and src-leaf in range(8,228,20),'memcmp')
        left,right = mem.bytes_at(dst,n),mem.bytes_at(src,n)
        check(left in (d.key(43),d.key(70)),'lookup')
        m.regs[x.RAX] = ((left > right)-(left < right)) & 0xffffffff

    def move(m):
        dst,src,n = (m.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        check(len(moves)<2,'duplicate')
        suffix = [44,60,69,71,72,73,74] if not moves else [71,72,73,74]
        check(n == len(suffix)*20,'size')
        check(dst == src+20,'stride')
        data = mem.bytes_at(src,n)
        check(data == packed(suffix),'suffix')
        moves.append((src-leaf,dst-leaf,n))
        mem.put_bytes(dst,data)
        m.regs[x.RAX] = dst

    cpu.slots.update({slot:move,0x64dfb50:compare})


env['install'] = populated
ctx['env']['configure'] = configure
patches = None
for i,(start,held,count,query) in enumerate(tests):
    head = 3*(i%2)
    body,payload,path,steps = ctx['project'](query)
    check(body == env['ns']['lines'][i],'body')
    print('PASS',tests[i],head,payload.hex(),steps,body.decode())
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])
for va,old,new,reason in [(0x3506481,2,1,'size'),
                          (0x3506462,1,0,'stride'),
                          (0x3506477,0x8e,0x4e,'stride')]:
    check(a.raw(va,1)[0] == old,'anchor')
    patches = {va:new}
    try:
        ctx['project'](query)
    except ValueError as e:
        check(str(e) == reason,str(e))
        print('REJECT %x %x -> %x' % (va,old,new),reason)
    else:
        raise AssertionError('mutation')
