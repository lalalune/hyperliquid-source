"""Compare whole duration bulk insert and rebalance symbols, including panic data."""
from pathlib import Path
from hashlib import sha256
import json
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'duration-collector'))
from compare import TARGET, data, secs, slots, decode, lines, show, validate, verify_calls

assert __debug__
cmd = ['rustc', '--edition=2021', '--crate-type=cdylib', '-O', '-Clto=thin',
       '-Ccodegen-units=16', '-Coverflow-checks=yes', '--emit=obj']
bulk, steal, dedup = 0x353a200, 0x3524c90, 0x3654490


def read_target(v, n):
    s, = [s for s in secs if s['name'] in ('.rodata', '.data.rel.ro')
          and s['address'] <= v <= s['address'] + s['size'] - n]
    pos = v - s['address'] + s['offset']
    return data[pos:pos+n]


def extract(obj, sym):
    blob = obj.read_bytes()
    headers = [l.split() for l in lines('objdump', '-h', obj)]
    sections = {r[1]: (int(r[5], 16), int(r[2], 16))
                for r in headers if r and r[0].isdigit()}

    def section(name):
        pos, size = sections[name]
        return blob[pos:pos+size]

    def refs(name):
        return [l.split() for l in lines('objdump', '-r', '-j', name, obj)
                if 'R_X86_64_' in l]

    text = '.text.' + sym
    raw = section(text)
    row, = [l.split() for l in lines('nm', '-S', obj) if l.endswith(' ' + sym)]
    assert int(row[0], 16) == 0 and int(row[1], 16) == len(raw)
    fields = []
    for offset, kind, expr in refs(text):
        name, addend = expr.rsplit('-', 1)
        assert int(addend, 16) == 4
        body = path = None
        if kind == 'R_X86_64_PC32':
            if name.startswith('.L'):
                r, = [l.split() for l in lines('objdump', '-t', obj) if l.endswith(' ' + name)]
                start, size = int(r[0], 16), int(r[-2], 16)
                body = section(r[-3])[start:start+size]
                assert len(body) == size
            else:
                body = section(name)
            if name.startswith('.data.rel.ro'):
                assert refs(name) == [['0000000000000000', 'R_X86_64_64', '.rodata.str1.1']]
                path = section('.rodata.str1.1')
        fields.append((int(offset, 16), kind, name, body, path))
    return sym, raw, fields


def build(src):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run([*cmd, '--out-dir', tmp, src], check=True)
        defs = [(o, l.split()[-1]) for o in Path(tmp).glob('*.o')
                for l in lines('nm', '-S', o) if ' T ' in l or ' t ' in l]
        result = {}
        for addr, token in [(bulk, '9bulk_push17'), (steal, '15bulk_steal_left17'),
                            (dedup, 'DedupSortedIter')]:
            (obj, sym), = [(o, s) for o, s in defs if token in s]
            result[addr] = extract(obj, sym)
            if src.name == 'map.rs':
                break
        return result


def check_data(v, body, path):
    if path is None:
        print('compare data', body, read_target(v, len(body)))
        assert len(body) > 0 and read_target(v, len(body)) == body
        print('message', hex(v), body)
    else:
        assert len(body) == 24 and body[:8] == bytes(8)
        n, line, col = struct.unpack('<QII', body[8:])
        assert body[8:] == read_target(v+8, 16)
        assert path == read_target(slots[v], n) + b'\0'
        print('location', hex(v), body.hex(), hex(slots[v]), path, line, col)


def compare(addr, bindings):
    sym, raw, refs = built[addr]
    ins = decode(addr)
    show(ins)
    target = b''.join(i.bytes for i in ins)
    print(sym, len(raw), sha256(raw).hexdigest(), raw.hex())
    assert len(raw) == len(target) and len(refs) == len(bindings)
    placed = bytearray(raw)
    for (p, kind, name, body, path), (token, dest) in zip(refs, bindings):
        assert token in name and raw[p:p+4] == bytes(4)
        if body is not None:
            check_data(dest, body, path)
        elif dest >= 0x64df000:
            assert kind == 'R_X86_64_GOTPCREL'
        else:
            assert kind == 'R_X86_64_PLT32' and raw[p-1] == 0xe8
            if dest in built:
                assert name.removeprefix('.text.') == built[dest][0]
        struct.pack_into('<i', placed, p, dest - 4 - addr - p)
        print(hex(p), kind, name, '-4', hex(dest))
    if addr == bulk:
        prior = here.parents[1] / 'RE-002-node115-sysroot-imports-link'
        r = json.loads((prior / 'linked-comparison.json').read_text(encoding="utf-8"))['records'][493]
        assert r['id'] == 'node115-rsc-353a200'
        assert sha256(raw).hexdigest() == r['unlinked_sha256']
        off = r['source_offset']
        old = (prior / 'linked-code.bin').read_bytes()[off:off+len(raw)]
        assert sha256(old).hexdigest() == r['source_body_sha256']
        partial = bytearray(raw)
        for p in r['placed']:
            partial[p:p+4] = placed[p:p+4]
        assert partial == old
        pending = [x['offset'] for x in r['relocations']]
        assert pending == [p for p, *_ in refs if p not in r['placed']]
        assert sum(a == b for a, b in zip(old, target)) == r['after'] == 1432
        print('prior', r['id'], '1432/1459 remaining fields', pending)
    print('placed', placed.hex())
    print('differences', sum(x != y for x, y in zip(raw, target)),
          [i for i, (x, y) in enumerate(zip(placed, target)) if x != y][:30])
    assert placed == target and placed[:-1] != target
    for j in range(len(raw)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    print('PASS', hex(addr), 'bytes', len(raw), 'placements', len(refs),
          'flips', len(raw), 'truncation 1')


for tool in ['rustc', 'objdump', 'nm', 'readelf']:
    print(lines(tool, '--version')[0])
print(*cmd)
base = here.parent / 'duration-btree-collector/map.rs'
for src in [base, here.parent / 'duration-collector/collector.rs', here / 'bulk.rs']:
    print(src.name, sha256(src.read_bytes()).hexdigest())
caller = decode(0x387e760)
validate(caller, bulk, [0xd5])
show([i for i in caller if i.address == 0x387e835])
verify_calls({0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df490: 0x141e251,
              0x64df730: 0x1680e60, 0x64df830: 0x1680c10})
imports = set()
for l in lines('readelf', '-Wr', TARGET):
    if l.startswith(('00000000064df508 ', '00000000064df568 ')):
        print(l)
        imports.add(int(l.split()[0], 16))
        assert 'GLOB_DAT' in l and ('memcpy@' if '508 ' in l[:17] else 'memmove@') in l
assert imports == {0x64df508, 0x64df568}
control = build(base)[bulk][1]
print('without split', len(control), control.hex())
assert len(control) == 2100
built = build(here / 'bulk.rs')
assert built == build(here / 'bulk.rs')
panic = ('5panic', 0x64df730)
err = ('handle_alloc_error', 0x64df490)
free = ('sdallocx', 0x64df4a0)
move = ('memmove', 0x64df568)
copy = ('memcpy', 0x64df508)
compare(dedup, [])
compare(steal, [move, copy, copy, move, copy,
                ('.rodata', 0x797e52), ('.data.rel.ro', 0x64651b8), panic,
                ('.rodata', 0x797ea1), ('.data.rel.ro', 0x6465188), panic,
                ('.rodata', 0x797ed4), ('.data.rel.ro', 0x64651a0), panic,
                ('.rodata', 0x797df5), ('.data.rel.ro', 0x6465110), panic])
compare(bulk, [('malloc', 0x64df480), ('DedupSortedIter', dedup), free,
               ('bulk_steal_left', steal), err, ('.rodata', 0x797cfc),
               ('.data.rel.ro', 0x6465038), panic, err, ('.L', 0x4585c0),
               ('.data.rel.ro', 0x64650b0), panic, err, ('.data.rel.ro', 0x64650c8),
               ('unwrap_failed', 0x64df830), free, free, ('_Unwind_Resume', 0x63f0a50)])
