"""Specialize the parent synthetic heap for mixed position stores."""
import inspect
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print('node115', v.TARGET)
for start in [0x3914040, 0x4205370, 0x45050e0, 0x44770f0, 0x4203d00, 0x3cd25c0, 0x455cb20, 0x3db0ea0, 0x390eca0, 0x4206f70]:
    a, b = img.exact_fde(start)
    print('FDE', hex(a), hex(b), sha256(img.blob[img.offset(a):img.offset(a)+b-a]).hexdigest())


def cases():
    for i in range(60):
        wanted = (i//5) % 5
        users = []
        for j in range(3):
            n = [13, 23, 31, 32][(j+i)%4]
            rows = []
            for asset in range(n):
                size = 0 if asset == (wanted+1)%5 else -1
                if asset == wanted:
                    size = 10 if j == (i//3)%3 or i%7 == 0 else 2
                rows.append((asset, (asset+i//5+j)%2, 200+asset, size, -3, 4, 5))
            users.append((100+j, rows))
        yield [s.double(0.5)]*5, [20]*5, [s.MIN]*5, users


def install(mem, i, n):
    root = s.BASE + 0x40000 + 0x3000*i
    slots[i] = []
    assert n in (13,23,31,32)
    leaves = (n+12)//12
    for j, word in enumerate([1<<63, root, 1, n]):
        mem.write(s.account(i)+8*j, 8, word)
    mem.write(root+0x322, 2, leaves-1)
    for edge in range(leaves):
        node = root + (edge+1)*0x400
        mem.write(root+0x328+8*edge, 8, node)
        mem.write(node+0x2c0, 8, root)
        mem.write(node+0x320, 2, edge)
        count = (n+1+edge)//leaves-1
        mem.write(node+0x322, 2, count)
        for j in range(count):
            slots[i].append((node+0x2c8+8*j, node+64*j))
        if edge+1 < leaves:
            slots[i].append((root+0x2c8+8*edge, root+64*edge))
    assert len(slots[i]) == n


# Keep the parent's real instruction paths and all pointer assertions.
slots = {}
source = inspect.getsource(s.interpret)
def replace(old, new):
    global source
    assert source.count(old) == 1
    source = source.replace(old, new)


replace('return pos_base(i)+72*((ordinal+i+j)%5)', 'return slots[i][j][1]-8')
replace('put(current+0x48,cross)', 'install(mem,i,len(positions))\n            put(current+0x48,cross)')
replace('put(pos_entry(i,j),asset,', 'put(slots[i][j][0],asset)\n                put(pos_entry(i,j)+8,')
# Additional fixture plumbing for the consuming iterator and fresh vector.
replace('cpu.step_limit = 1000000', '''cpu.step_limit = 1000000
    mem.statics[0x64df498] = img.relative()[0x64df498]''')
replace('entries=cpu.real', 'cpu.real.update({0x3db0ea0,0x390eca0})\n    entries=cpu.real')
replace('cpu.calls={', 'cpu.slots[mem.statics[0x64df498]]=ignore\n    cpu.calls={')
replace('if c.at in (0x36eff8e', '''if c.at == 0x3db0eea:
            n = len(slots[selected[0]])
            assert c.regs[x.RDI] == 72*n
            c.regs[x.RAX] = BASE+0x60000
        elif c.at in (0x36eff8e''')
replace('if row.va == 0x4203e80:', '''if row.va == 0x3db0ea0:
                pending[:] = [mem.bytes_at(k,8)+mem.bytes_at(v,64) for k,v in slots[selected[0]]]
            if row.va == 0x3cd2700 and pending:
                index = selected[0]
                n = len(pending)
                addr = BASE+0x60000
                assert [mem.read(account(index)+8*j,8) for j in range(4)] == [n,addr,0,n]
                assert mem.bytes_at(addr,n*72) == b''.join(pending)
                slots[index] = [(addr+j*72,addr+j*72+8) for j in range(n)]
                pending.clear()
            if row.va == 0x4203e80:''')
replace('yield fields(args),fields(values)', '''assert not pending
        values.extend(int(mem.read(account(i),8)==1<<63) for i in range(len(users)))
        yield fields(args),fields(values)''')
pending = []
print('allocator shim',hex(img.relative()[0x64df498]))

scope = dict(vars(s), pending=pending, slots=slots, install=install, examples=cases)
exec(source, scope)
interpret = scope['interpret']
counts = Counter()
ref = list(interpret(img))
for i, (inputs, output) in enumerate(ref):
    data = list(map(int, inputs.split()))
    _, _, who, asset, n = map(int, output.split()[:5])
    flags = list(map(int,output.split()[-3:]))
    counts['demoted'] += flags.count(0)
    counts['records'] += n
    counts['restricted'] += data[17]
    pos = 19+data[18]
    pos += 1+data[pos]
    for j in range(3):
        length = data[pos+2]
        if data[pos] == who:
            counts[length] += 1
            counts['isolated'] += data[pos+4+asset*7]
        pos += 3+7*length
    assert pos == len(data)
    print('input', i, inputs)
    print('target', output)
print('counts', counts)
for at, old, new in [(0x3cd25f2, 32, 31), (0x3cd25f2, 32, 33), (0x4203e96, 1, 2), (0x4203ea5, 0x29, 1), (0x4203fa9, 0x29, 1)]:
    assert img.blob[img.offset(at)] == old
    i = next(i for i, row in enumerate(interpret(img, {at: new})) if ref[i] != row)
    print('detected', hex(at), old, new, i)
