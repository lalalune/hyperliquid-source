"""Tag 418, from non-ring descriptor through paired stores."""
import hashlib
import random
import struct
import subprocess
import sys
from static_flow import decode, ops, run, mask

decode(0x2d301b0, 0x2d3082e, False)
assert ops[0x2d30203][1:] == ('jno', [(0x2d30277, 8)])
assert ops[0x2d3042c][2][0][0] == 0x2d30eb0
# INC's carry is dead before CMP. r8b has an independent dictionary
# entry because SETA defines it and no upper bits are used thereafter.
pc = 0x2d30249
nxt, op, args = ops[pc]
assert op == 'inc' and args == [('rcx', 8)] and ops[nxt][1] == 'cmp'
ops[pc] = nxt, 'add', args + [(1, 8)]
rng = random.Random(3908)
data, expected, visited = bytearray(), bytearray(), set()
hits = inner = changed = 0
for j in range(2048):
    height = j % 3
    # Full balanced synthetic trees with 5..11 keys per nonroot node.
    mem = {0:1<<63, 8:0, 16:height, 200:418, 216:500, 224:2, 0x64e4ea8:0x4524e40}
    slots, nodes = [], []

    def build(h):
        node = 10000 + len(nodes)*2048
        nodes.append(node)
        count = rng.randint(1, 3) if h and h == height else rng.randint(5, 11)
        mem[node+0x4da] = count
        for i in range(count+1):
            if h:
                mem[node+0x4e0+8*i] = build(h-1)
            if i < count:
                slots.append((node+8+8*i, node+96+104*i, h))
        return node

    if j % 19:
        mem[8] = build(height)
    keys = sorted({rng.getrandbits(64) for _ in slots})
    if keys:
        keys[0], keys[-1] = 0, mask
    for i, (addr, value, _) in enumerate(slots):
        mem[addr] = keys[i]
        mem[value+48] = mem[value+56] = (i%256)*0x0101010101010101
    key = rng.getrandbits(64)
    if keys and j%4:
        idx = rng.choice([i for i,s in enumerate(slots) if s[2]==height]) if j%4==1 else rng.randrange(len(keys))
        key = keys[idx]
    fields = [1,3,5,1+int(j%7==0),mask if j%5==0 else 2,mask if j%5==0 else 4]
    for i,x in enumerate(fields):
        mem[1100+(i//3)*648+(i%3)*8] = x
    data.extend((' '.join(map(str,[key,*fields,*keys]))+'\n').encode())
    regs = dict(r14=0,r15=key,r13=200,r12=42,rsp=3000,rbx=81,r8b=0)
    hit = key in keys
    run(0x2d30205,0x2d30414 if hit else 0x2d3062e,regs,mem,visited)
    if hit:
        hits += 1
        _, v, h = slots[keys.index(key)]
        assert regs['rbp'] == v
        inner += h > 0
        changed += mem[v+48] != (keys.index(key)%256)*0x0101010101010101
    expected.append(hit)
    for i, (_, v, _) in enumerate(slots):
        blob = bytearray([i%256]*104)
        struct.pack_into('<QQ',blob,48,mem[v+48],mem[v+56])
        expected.extend(struct.pack('<Q',keys[i])+blob)
assert all(x in visited for x in ops if 0x2d30205 <= x < 0x2d30277)
actual = subprocess.check_output([sys.argv[1]],input=data)
assert actual == expected and changed and inner
print('control ignore internal values',inner,'control omit updates',changed,'hits',hits)
print('matched tree and ring 2048/2048',*[hashlib.sha256(x).hexdigest() for x in (data,actual)])
# Corrupt the value stride on the final (nonempty, hit) fixture.
assert hit
ops[0x2d30245][2][1] = (-96, 8)
bad = dict(r14=0,r15=key,r8b=0)
try:
    run(0x2d30205,0x2d3037a,bad,mem,set())
except KeyError:
    print('stride corruption rejected by unmapped load')
else:
    assert bad['rbp'] != v
    print('stride corruption rejected by destination')
