"""RE-001 #3906. Four clocked connection events on node #115."""
import argparse
import json
from pathlib import Path
import struct
import runpy

HERE = Path(__file__).resolve().parent
writer = runpy.run_path(str(HERE.parent / 'RE-001-node115-gossip-errors-2d4d750' / 'compare.py'))
SLOTS, STEMS = writer['SLOTS'], writer['STEMS']
objects, decode = writer['objects'], writer['decode']
from search import c, fde_extents, linked, sha
from verify import callers, check_cie, helper, imports, unwind

# Function, length, serializer, literal, sites (owner, literal load, direct call).
EVENTS = {
    0x2d4d2c0: ('reject', 626, 0x25f4d70, 0x4359f6, b' rejecting gossip stream because ',
                [(0x2accee0, 0x2acdc9e, 0x2acdd23), (0x2ad0db0, 0x2ad1bb9, 0x2ad1c3e)]),
    0x2d4dc50: ('max_age', 534, 0x25efdc0, 0x6056de, b'dropping connection',
                 [(0x2accee0, 0x2ad085a, 0x2ad08aa), (0x2ad0db0, 0x2ad4867, 0x2ad48b7)]),
    0x2d4e080: ('limit_hit', 535, 0x25f1b40, 0x6061c2, b'Dropping tcp stream over concurrency limit',
                 [(0x2afa140, 0x2afaaac, 0x2afab0b)]),
    0x2d4e730: ('disconnect', 646, 0x25f4170, 0x6056de, b'dropping connection',
                  [(0x2accee0, 0x2ad0646, 0x2ad0683), (0x2ad0db0, 0x2ad4656, 0x2ad4690)]),
}
TIMESTAMP, TEXT, IP, UINT, END = 0x2506050, 0x25bf330, 0x26a71c0, 0x25fba40, 0x14c37f0
SEQUENCES = {
    'reject': [TIMESTAMP, TEXT, IP, 0x25f9bf0, UINT, END],
    'max_age': [TIMESTAMP, TEXT, IP, 0x25f9bf0, TEXT, END],
    'limit_hit': [TIMESTAMP, TEXT, TEXT, 0x231e050, TEXT, 0x25f9bf0, END],
    'disconnect': [TIMESTAMP, TEXT, IP, TEXT, UINT, TIMESTAMP, 0x25f9bf0, END],
}


def check_sites(t):
    sites = callers(t, set(EVENTS))
    for a, (name, size, put, label, text, refs) in EVENTS.items():
        if not (sites[a] == [[hex(owner), hex(call)] for owner, _, call in refs]):
            raise AssertionError()
        if not (t.read(label, len(text)) == text):
            raise AssertionError()
        for owner, load, call in refs:
            seq = {i.address: i for i in decode(t, owner) if load <= i.address <= call}
            labels = [i.address+i.size+struct.unpack('<i', i.bytes[-4:])[0]
                      for i in seq.values() if i.mnemonic == 'lea' and 'rip' in i.op_str]
            if not (labels[0] == label and seq[load].mnemonic == 'lea'):
                raise AssertionError()
            if name == 'max_age':
                if not (0x6056f1 in labels and t.read(0x6056f1, 26) == b'max connection age reached'):
                    raise AssertionError()
            if not (seq[call].mnemonic == 'call' and seq[call].op_str == hex(a)):
                raise AssertionError()
            print(name, hex(owner), hex(load), text, t.read(load, call+5-load).hex())
        calls = [int(i.op_str, 16) for i in decode(t, put) if i.mnemonic == 'call'
                 and i.op_str.startswith('0x')]
        print(hex(put), list(map(hex, calls)))
        if not (calls[:len(SEQUENCES[name])] == SEQUENCES[name]):
            raise AssertionError()
    return sites


def compare(root, t, sites, frames):
    models = list(objects(root))
    windows = []
    pool = b''
    for a, (name, size, put, *_) in EVENTS.items():
        [(obj, fn)] = [(o, f) for o, f in models if f[0] == name]
        src = fn[1]
        if not (len(src) == size and t.fde[a] == frames[a]['end'] == a+size):
            raise AssertionError()
        body = t.read(a, size)
        fields = c.rows_for(fn)
        dests = [0x64e0990, 0x64e0f80, 0x64df4a0, 0x64e0020, 0x2df6940, put,
                 0x64e0f88, 0x14c3950, 0x1533e80, 0x14c4d00]
        owned = name in ('reject', 'disconnect')
        dests += ([0x64df4a0]*2 if owned else []) + [0x63f0a50]
        stems = STEMS if owned else STEMS[:10]+STEMS[-1:]
        diff = c.byte_progress.compare(src, body, fields)
        if not (diff['relocation_qualified'] and linked(a, body, fields) == dests):
            raise AssertionError()
        counts, errors, _ = c.operand_check(t, obj, fn, a)
        if not (not errors):
            raise AssertionError()
        eh = unwind(t, obj, fn, frames[a])
        eh['cie_hex'] = check_cie(t, obj, fn, frames[a])
        print(name, hex(a), sha(src), sha(body), diff, eh)
        print(body.hex())
        misses, placed = {}, bytearray(src)
        for dest, stem, field, (x, k, sym, add) in zip(dests, stems, fields, fn[2], strict=True):
            symbol = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            if not (stem in symbol and src[x:x+4] == bytes(4)):
                raise AssertionError()
            if not (add == -4 and k == (9 if dest in SLOTS else 4)):
                raise AssertionError()
            field.update(destination=hex(dest), symbol=symbol.split('.llvm.', 1)[0])
            struct.pack_into('<i', placed, x, dest+add-(a+x))
            if dest in SLOTS:
                if not (t.rel[dest] == SLOTS[dest]):
                    raise AssertionError()
                field['pointee'] = hex(SLOTS[dest])
            elif dest != 0x63f0a50:
                trials = [helper(t, unit, g, dest) for unit, g in models if g[0] == symbol]
                if not (trials and all(r['status'] == 'length' for r in trials)):
                    raise AssertionError()
                misses[hex(dest)] = trials
            print(field)
        print(misses)
        if not (placed == body):
            raise AssertionError()

        def accept(start, candidate):
            return (c.byte_progress.compare(src, candidate, fields)['relocation_qualified']
                    and linked(start, candidate, fields) == dests)

        hits = [x for x in t.bylen[size] if c.byte_progress.compare(
            src, t.read(x, size), fields)['relocation_qualified']]
        print('equal size', len(t.bylen[size]), 'pre-binding', list(map(hex, hits)))
        for x in hits:
            print(hex(x), list(map(hex, linked(x, t.read(x, size), fields))))
        if not ([x for x in hits if accept(x, t.read(x, size))] == [a]):
            raise AssertionError()
        for delta in (-1, 1):
            if not (not accept(a+delta, t.read(a+delta, size))):
                raise AssertionError()
        for i in range(size):
            changed = bytearray(body)
            changed[i] ^= 1
            if not (not accept(a, changed)):
                raise AssertionError()
        windows.append(dict(start=a, end=a+size, rust_symbol=name, comparison=diff,
                            component='foundation', dependency=None, offset=len(pool),
                            helper_misses=misses, callers=sites[a], operands=dict(counts),
                            symbol='Clocked connection writer '+name,
                            raw_equal_bytes=diff['raw_equal_bytes'], unwind=eh, relocations=fields,
                            body_sha256=sha(src), target_body_sha256=sha(body)))
        pool += src
    doc = dict(target_sha256=c.SHA, crate='probe', windows_total=4, bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
               unique_bodies=4, windows=windows)
    return {'bodies.bin': pool, 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    t = c.Target()
    imports(t)
    print('node115', c.SHA)
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    sites = check_sites(t)
    result = compare(args.root/'first', t, sites, frames)
    if not (result == compare(args.root/'second', t, sites, frames)):
        raise AssertionError()
    controls = list(objects(args.root/'control'))
    for name, *_ in EVENTS.values():
        [b] = [f[1] for o, f in controls if f[0] == name]
        print('borrowed', name, len(b), sha(b))
        if not (len(b) == (585 if name in ('reject', 'disconnect') else 516)):
            raise AssertionError()
    for file, data in result.items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            if not ((HERE/file).read_bytes() == data):
                raise AssertionError()
