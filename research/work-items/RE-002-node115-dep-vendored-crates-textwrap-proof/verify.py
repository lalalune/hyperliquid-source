"""Predict fill's 64 operands without using its target bytes or decoded references."""
import json
import struct
from hashlib import sha256
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('assertions required')
here = Path(__file__).resolve().parent
probe = here.parent / 'RE-002-i3929-p01-clap-parser-help'
obj = json.loads((here / 'object.json').read_text(encoding="utf-8"))
node = Path('artifacts/node/115/hl-node')
digest = sha256(node.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest)
elf = ELFFile(node.open('rb'))
section = elf.get_section_by_name
base = 0x165bcd0
fill = obj['fill']
raw = bytes.fromhex(fill['code'])
records = json.loads((probe / 'census.json').read_text(encoding="utf-8"))['records']
prior, = [r for r in records if r['start'] == base]
assert prior['source_symbol'] == fill['symbol']
assert sha256(raw).hexdigest() == prior['source_body_sha256']
assert [(o, k, a) for o, k, a, _ in fill['reloc']] == [
    (r['offset'], r['kind'], r['addend']) for r in prior['relocations']]
assert len(fill['reloc']) == 64 and len(raw) == 4057
windows = json.loads(Path('research/catalogue/byte-coverage.json').read_text(encoding="utf-8"))['windows']
owners = {w['start']: w for w in windows if w['target'] == 'node115'}
assert owners[base]['target_body_sha256'] == prior['target_body_sha256']
assert prior['raw_equal_bytes'] == 3807
fde = {}
for line in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]:
    cols = line.split()
    fde[int(cols[0], 16)] = (int(cols[2]), int(cols[4], 16))


def read(name, va, size):
    sec = section(name)
    off = va - sec['sh_addr']
    assert 0 <= off <= sec['sh_size'] - size
    elf.stream.seek(sec['sh_offset'] + off)
    return elf.stream.read(size)


def body(va):
    size, entry = fde[va]
    header = read('.eh_frame', entry, 21)
    delta, length, aug, lsda = struct.unpack_from('<iIBi', header, 8)
    assert entry + 8 + delta == va and length == size and aug == 4
    print('FDE', hex(entry), hex(va), size, 'LSDA', hex(entry+17+lsda), header.hex())
    return read('.text', va, size)


def difference(a, b):
    return sum(x != y for x, y in zip(a, b, strict=True))


def cfg(va, code):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(code, va)}
    assert sum(i.size for i in ins.values()) == len(code)
    edges = [(i.address, i.operands[0].imm) for i in ins.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM]
    assert all(dest in ins for _, dest in edges)
    print('instructions/direct jumps/backward', len(ins), len(edges), sum(a>b for a,b in edges))
    return ins


rela = {a: v for a, k, v in struct.iter_unpack('<QQq', section('.rela.dyn').data()) if k == 8}
got = section('.got')
slots = {a: v for a, v in rela.items() if 0 <= a-got['sh_addr'] < got['sh_size']}


def slot(target):
    result, = [s for s, v in slots.items() if v == target]
    return result


ro = section('.rodata').data()
robase = section('.rodata')['sh_addr']
for path in [b'z_vendor/textwrap/src/lib.rs', b'z_vendor/textwrap/src/splitting.rs']:
    assert ro.count(path) == 1
    print(path.decode(), hex(robase + ro.index(path)))


def run(locations):
    matches = []
    data = section('.data.rel.ro')
    buf = data.data()
    for _, path, line, col in locations:
        hits = set()
        suffix = path.encode()
        for a, v in rela.items():
            i = a - data['sh_addr']
            if 0 <= i <= len(buf)-24 and robase <= v < robase+len(ro):
                n, l, c = struct.unpack_from('<QII', buf, i+8)
                if (l, c) == (line, col) and len(suffix) <= n <= 512:
                    if ro[v-robase:v-robase+n].endswith(suffix):
                        hits.add(a)
        matches.append(hits)
    starts = set.intersection(*[{a-24*i for a in hits} for i, hits in enumerate(matches)])
    return matches, starts


loc = obj['locations']
assert len(loc) == 23
hits, starts = run(loc)
start, = starts
print('Location run', hex(start), 'multiplicities', *map(len, hits))
bindings = {name: start+24*i for i, (name, *_) in enumerate(loc)}
bad = [row.copy() for row in loc]
bad[-1][-1] += 1
assert not run(bad)[1]
print('corrupt last Location column rejected')
for sym, data in obj['tables'].items():
    table = bytes.fromhex(data)
    pos = ro.index(table)
    assert ro.find(table, pos+1) == -1
    bindings[sym] = slot(robase+pos)
    print('table', hex(robase+pos), len(table), sha256(table).hexdigest())

split = obj['split']
src = bytes.fromhex(split['code'])
candidates = [a for a, (n, _) in fde.items() if n == len(src) and
              not (a < base+len(raw) and a+n > base) and read('.text', a, 128) == src[:128]]
split_va, = candidates
target = body(split_va)
cfg(split_va, target)
assert 'HyphenSplitter' in owners[split_va]['label']
mask = {i for o,k,d,s in split['reloc'] for i in range(o,o+4) if k in (2,4,9) and d == -4}
assert all(i in mask or x == y for i,(x,y) in enumerate(zip(src,target,strict=True)))
print('split raw differences', difference(src,target), 'field bytes excluded', len(mask))
bindings[split['symbol']] = slot(split_va)

peers = {}
for rec in records:
    a = rec['start']
    if a == base:
        continue
    assert rec['end'] <= base or a >= base+len(raw)
    buf = read('.text', a, rec['bytes'])
    assert sha256(buf).hexdigest() == rec['target_body_sha256']
    for rel, ref in zip(rec['relocations'], rec['references'], strict=True):
        if rel['kind'] in (4,9) and rel['addend'] == -4:
            o = rel['offset']
            dest = a+o+4+struct.unpack_from('<i', buf, o)[0]
            peers.setdefault((ref[0], rel['kind']), []).append((a+o,dest))

for _, kind, _, sym in fill['reloc']:
    if sym in bindings:
        continue
    sites = peers.get((sym, kind))
    if sites:
        dest, = {d for _, d in sites}
        print('peer', len(sites), hex(sites[0][0]), hex(dest), sym)
        bindings[sym] = dest
    else:
        assert kind == 9
        address, = [a for a,w in owners.items() if sym in w['label'] and a in slots.values()]
        w = owners[address]
        assert address+w['bytes'] <= base or address >= base+len(raw)
        assert sha256(read('.text', address, w['bytes'])).hexdigest() == w['target_body_sha256']
        bindings[sym] = slot(address)
        print('registered', hex(address), sym)


def link(mapping):
    result = bytearray(raw)
    for off, kind, addend, sym in fill['reloc']:
        assert kind in (2,4,9) and addend == -4 and result[off:off+4] == bytes(4)
        struct.pack_into('<i', result, off, mapping[sym]+addend-(base+off))
    return result


caller = 0x16562d0
caller_bytes = body(caller)
assert sha256(caller_bytes).hexdigest() == owners[caller]['target_body_sha256']
incoming = [i for i in cfg(caller, caller_bytes).values() if i.mnemonic == 'call'
            and i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm == base]
assert len(incoming) == 2
for call in incoming:
    print('incoming', hex(call.address), call.bytes.hex(), hex(base))
prediction = link(bindings)
actual = body(base)
ins = cfg(base, actual)
for off, kind, _, sym in fill['reloc']:
    va = base+off
    inst, = [i for i in ins.values() if i.address <= va < i.address+i.size]
    assert inst.address + (inst.imm_offset if kind == 4 else inst.disp_offset) == va
    dest = bindings[sym]
    print('%04x %s %x %s %s' % (off, inst.mnemonic, dest, hex(slots[dest]) if dest in slots else '-',
                                  prediction[off:off+4].hex()))
    if sym == split['symbol']:
        assert inst.mnemonic == 'call'
        print('split call', hex(inst.address), inst.bytes.hex())
print('fill raw/linked differences', difference(raw,actual), difference(prediction,actual))
print('linked sha256', sha256(prediction).hexdigest())
assert prediction == actual and difference(raw,actual) == 250
for idx in (0,1):
    sym = loc[idx][0]
    for other in sorted(hits[idx]-{bindings[sym]}):
        assert link({**bindings, sym:other}) != actual
    print('wrong Location alternatives rejected', len(hits[idx])-1)
wrong = link({**bindings, split['symbol']:bindings[next(s for s in bindings if 'str_width' in s)]})
assert wrong != actual
print('wrong split slot differing bytes', difference(wrong, actual))
