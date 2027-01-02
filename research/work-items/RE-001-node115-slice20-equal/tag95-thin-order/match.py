"""Place tag 95 ThinLTO symbols and compare their exception metadata."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-l1map-iter-cmp')
import rebuild as elf

sha = lambda b: hashlib.sha256(b).hexdigest()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
node = elf.Node()
print('RE-010 #3914', sha(node.d), 'capstone', cs.__version__)
objects = [elf.Object(p.read_bytes()) for p in sorted(Path(sys.argv[1]).glob('cg.link*.rcgu.o'))]
elf.DATA.update({y[0]: (o, y) for o in objects for y in o.sym
                 if y[0] and y[1] & 15 == 1 and 0 < y[2] < 0xff00})
for o in objects:
    for name, y in o.fn.items():
        if '5order17' in name or '4same17' in name:
            print('symbol', name, y[4], sha(o.function(name)[0]))

order = sys.argv[2] == 'order'
if order:
    key, va, end, call, frame, table = '5order17', 0x4e5c5a0, 0x4e5cc94, 0x4e02e2d, 0x1305fd0, 0x37eb98
else:
    if not (sys.argv[2] == 'same'):
        raise AssertionError()
    key, va, end, call, frame, table = '4same17', 0x4e55ff0, 0x4e56693, 0x4e07b61, 0x1305b1c, 0x37e9f4
obj, name = [(o, n) for o in objects for n in o.fn if key in n][0]
raw, rows = obj.function(name)
target = node.at(va, end-va)
if not (node.fde[va]['end'] == end and len(raw) == len(target)):
    raise AssertionError()
edge, = md.disasm(node.at(call, 5), call)
if not (edge.mnemonic == 'call' and edge.operands[0].imm == va):
    raise AssertionError()
print('caller', hex(call), edge.bytes.hex(), 'extent', hex(va), hex(end))
print('target', sha(target), target.hex())
print('compiler', sha(raw), raw.hex())
placed = bytearray(raw)
locations = [0x64a3718, 0x64a3718, 0x64a2068, 0x64a3718]
slots = ([0x64dfb50] if order else []) + [x for loc in locations for x in (loc, 0x64df830)]
if not (len(rows) == len(slots)):
    raise AssertionError()
for row, dest in zip(rows, slots):
    off = row['offset']
    if not (row['width'] == 4 and row['addend'] == -4 and raw[off:off+4] == bytes(4)):
        raise AssertionError()
    if dest in locations:
        if not (row['kind'] == 2):
            raise AssertionError()
        if not (elf.same_data(node, obj, row['index'], 0, dest) == 'equal'):
            raise AssertionError()
        if not (node.slot[dest] == 0x43a956):
            raise AssertionError()
        print('location', hex(dest), node.at(dest, 24).hex(), node.at(node.slot[dest], 95))
    else:
        if not (row['kind'] == 9):
            raise AssertionError()
        if dest == 0x64dfb50:
            if not (row['symbol'] == node.slot[dest] == 'memcmp'):
                raise AssertionError()
        else:
            if not (row['symbol'].endswith('13unwrap_failed') and node.slot[dest] == 0x1680c10):
                raise AssertionError()
    struct.pack_into('<i', placed, off, dest-va-off-4)
    print('field', row, hex(dest), placed[off:off+4].hex())
if not (placed == target):
    raise AssertionError()
print('raw equal', sum(a == b for a,b in zip(raw,target)), 'placed', len(placed))
ins = list(md.disasm(raw, va))
if not (sum(i.size for i in ins) == len(raw)):
    raise AssertionError()
reads = [i for i in ins if any(x.type == 3 and x.mem.disp == 318 for x in i.operands)]
if not (len(reads) == 10):
    raise AssertionError()
for i in reads:
    print('length', hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

# Locate the FDE via the compiler text relocation, then its LSDA.
sec = obj.names.index('.eh_frame')
eh = obj.body(sec)
refs = {p: obj.names[obj.sym[idx][2]] for p,k,idx,a in obj.rel[sec] if k == 2 and a == 0}
field, = [p for p,s in refs.items() if s == '.text.' + name]
if not (refs[field+9] == '.gcc_except_table.' + name):
    raise AssertionError()
lsda = obj.body(obj.names.index(refs[field+9]))
if not (len(lsda) == 28 and lsda[:4] == bytes.fromhex("ffff0117") and lsda[-1] == 0):
    raise AssertionError()
print("section", lsda.hex())
lsda = lsda[:4+lsda[3]]
if not (len(lsda) == 27 and lsda == node.at(table, len(lsda))):
    raise AssertionError()
print('LSDA', hex(table), lsda.hex())

def fde(data, pos, original):
    size, back, pc, length, aug, ptr = struct.unpack_from('<IIiIBi', data, pos)
    if not (aug == 4 and length == len(raw)):
        raise AssertionError()
    if original:
        if not (pos+8+pc == va and pos+17+ptr == table):
            raise AssertionError()
    else:
        if not (pc == ptr == 0):
            raise AssertionError()
    cie = pos+4-back
    header = data[cie:cie+32]
    print('CIE', hex(cie), header.hex(), 'FDE', hex(pos), data[pos:pos+size+4].hex())
    if not (header[8:19] == bytes.fromhex('017a504c5200017810079b')):
        raise AssertionError()
    return header[:19]+header[23:], data[pos+21:pos+size+4]

a, rules = fde(node.d, frame, True)
b, emitted = fde(eh, field-8, False)
if not (a == b and emitted.startswith(rules) and emitted[len(rules):] in (b'', bytes(4))):
    raise AssertionError()
print('CFI equal', len(rules), 'extra DW_CFA_nop', len(emitted)-len(rules))
for blob, expected in [(placed, target), (lsda, node.at(table, 27)), (emitted[:len(rules)], rules)]:
    for i in range(len(blob)):
        bad = bytearray(blob)
        bad[i] ^= 1
        if not (bad != expected):
            raise AssertionError()
    print('low-bit mutations rejected', len(blob))
