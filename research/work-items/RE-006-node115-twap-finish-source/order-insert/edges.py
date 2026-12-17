"""Resolve all external code and data edges of both TWAP entry insertions."""
import json
import re
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import capstone as cs

root = Path(__file__).resolve().parent.parent
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
digest = lambda b: sha256(b).hexdigest()
assert digest(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest(data), sys.version.split()[0], cs.__version__)


def read(flag):
    return subprocess.check_output(['readelf', flag, node], text=True)


print(read('-v').splitlines()[0])
loads = [tuple(int(x, 16) for x in row.split()[1:5])
         for row in read('-lW').splitlines() if row.strip().startswith('LOAD ')]


def get(va, n):
    off, = [o + va - v for o, v, _, size in loads if v <= va and va+n <= v+size]
    return data[off:off+n]


frames = {int(a, 16): int(b, 16) for a, b in re.findall(r'pc=(\w+)\.\.(\w+)', read('-wf'))}
rels = read('-Wr').splitlines()
windows = json.loads(Path('research/byte-windows.json').read_text())['windows']
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, n):
    assert frames[a] == a+n
    raw = get(a, n)
    code = list(md.disasm(raw, a))
    assert sum(i.size for i in code) == n
    print('FDE', hex(a), hex(a+n), digest(raw))
    return code


def relative(addr, value):
    row, = [x for x in rels if x.startswith(f'{addr:016x} ')]
    print(row)
    assert 'R_X86_64_RELATIVE' in row and int(row.split()[-1], 16) == value


def registered(a, name):
    w, = [w for w in windows if w['start'] == a and name in w['label']]
    h = digest(get(a, w['end']-a))
    assert h == w['target_body_sha256']
    print(hex(a), name, h)


relative(0x64df770, 0x1680bd0)
registered(0x1680bd0, 'expect_failed')
relative(0x64df4a0, 0x635de30)
registered(0x635de30, '_rjem_sdallocx')
relative(0x649cc08, 0x4402cd)
loc = get(0x649cc08, 24)
msg = get(0x9171a2, 20)
path = get(0x4402cd, 24)
print(loc.hex(), path, msg)
assert struct.unpack('<QQII', loc) == (0, 24, 64, 17)
assert path == b'base/src/l1_map/entry.rs' and msg == b'Out of bounds access'
plt = get(0x63f0a50, 6)
assert plt[:2] == b'\xff\x25' and 0x63f0a56 + struct.unpack('<i', plt[2:])[0] == 0x64ee178
row, = [x for x in rels if x.startswith('00000000064ee178 ') and '_Unwind_Resume@' in x]
print(plt.hex(), row)
registered(0x51e78c0, 'dying_next')
pairs = [(0x5a10870, 0x4dd1790, 0x5b91300, 0x516eb70, 0x57e9850, 0x51f22f0),
         (0x5a10b10, 0x4dd7800, 0x5b80b40, 0x515c7b0, 0x57eadd0, 0x51f13e0)]
bodies = []
for caller, base, down, up, ring, tree in pairs:
    registered(ring, 'insert_mut')
    registered(tree, 'insert_entry')
    for va, packet in [(down, 'tree-demotion/compare'), (up, 'promotion-builders/compare'),
                       (0x57f36b0, 'order-ring-miss/trace')]:
        h = digest(get(va, frames[va]-va))
        print(hex(va), packet, h)
        assert h in (root / (packet+'.log')).read_text()
    entry, = [i for i in decode(caller, 0x295) if i.address == caller+0x260]
    print(hex(entry.address), entry.bytes.hex(), entry.mnemonic, entry.op_str)
    assert entry.mnemonic == 'call' and entry.op_str == hex(base)
    expected = {0xce: down, 0x156: 0x51e78c0, 0x1a4: 0x57f36b0, 0x1ff: up,
                0x2ca: ring, 0x2ed: 0x64df4a0, 0x356: 0x51e78c0, 0x4b5: tree,
                0x4eb: 0x9171a2, 0x4f2: 0x649cc08, 0x4fe: 0x64df770,
                0x526: 0x63f0a50, 0x54b: 0x63f0a50}
    code = decode(base, 1360)
    starts = {i.address for i in code}
    fields = {}
    for i in code:
        off = i.address-base
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts
        rip = any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                  for o in i.operands)
        if rip or i.mnemonic == 'call':
            dest = expected.pop(off)
            assert i.mnemonic == ('lea' if off in (0x4eb, 0x4f2) else 'call')
            assert (i.disp_size if rip else i.imm_size) == 4
            assert i.address+i.size+struct.unpack('<i', i.bytes[-4:])[0] == dest
            fields[off+i.size-4] = dest
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str, hex(dest))
        elif off in (0x2f5, 0x2f8, 0x4ba, 0x4c0, 0x4cc, 0x4d0, 0x4d2, 0x4f9):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert not expected
    raw = get(base, 1360)
    print(raw.hex())
    bodies.append((raw, fields))

# Compare two target bodies only. No reconstructed object is derived from either.
(a, left), (b, right) = bodies
assert left.keys() == right.keys()
external = {j for p in left for j in range(p, p+4)}
diff = {j for j in range(1360) if a[j] != b[j]}
assert diff <= external
print('raw differences', len(diff), 'non-field bytes equal', 1360-len(external))
for p, v in right.items():
    assert struct.pack('<i', v+1-pairs[1][1]-p-4) != b[p:p+4]
    if left[p] != v:
        print('different destination', hex(p), hex(left[p]), hex(v))
        assert struct.pack('<i', left[p]-pairs[1][1]-p-4) != b[p:p+4]


def accepts(candidate):
    if any(candidate[j] != a[j] for j in range(len(a)) if j not in external):
        return False
    return all(struct.unpack_from('<i', candidate, p)[0]+pairs[1][1]+p+4 == dest
               for p, dest in right.items())


assert accepts(b)
for j in range(len(b)):
    bad = bytearray(b)
    bad[j] ^= 1
    assert not accepts(bad)
print('rejected 1360 mutations including all 52 displacement bytes')
