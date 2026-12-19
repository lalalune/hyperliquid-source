"""RE-012 #3927. Bind projected vector releases to their originating collectors."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'projections'
sys.path.insert(0, str(HERE.parent / 'listing'))
from listing import Base, GOT, RESUME, c, controls, digest, fmt, operands, reject, require, routes, symbol

NEXT, BULK, GUARD = 0x153b6d0, 0x14994f0, 0x148a830
TWINS = [(0x1539340, 0x15bf2c0), (0x1539700, 0x15bfbb0)]
SIZES = {NEXT: 958, 0x1539340: 124, 0x15bf2c0: 124, 0x1539700: 120, 0x15bfbb0: 120,
         0x153e3f0: 143, 0x153e2e0: 123, 0x14c6d40: 279, BULK: 2330, GUARD: 159}
SLOTS = {**GOT, 0x64df830: (0x1680c10, 'unwrap_failed'), 0x64df730: (0x1680e60, '5panic')}
EXTERNAL = {0x64dfb50: 'memcmp', 0x64df9f8: 'bcmp', 0x64df568: 'memmove', 0x64df508: 'memcpy'}
LOCATIONS = {0x63fd858: (600, 48), 0x63fd888: (198, 39), 0x63f8290: (367, 9),
             0x63f83c8: (1538, 13), 0x63f82f0: (698, 9), 0x63f8308: (240, 77)}


class Objects(Base):
    def __init__(self, path):
        self.deps = path / 'post/all'


def constant(m, o, e, s, dst):
    raw = fmt.literal(e, s)
    require(bool(raw) and raw == m.read(dst, len(raw)), 'data bytes')
    links = o.links(e, s['st_shndx'])
    if dst not in LOCATIONS:
        require(not links and raw.startswith(b'assertion failed: '), 'literal')
        return dict(raw=raw.hex())
    require(len(raw) == 24 and set(links) == {0}, 'location')
    kind, addend, path_symbol = links[0]
    path = fmt.literal(e, path_symbol)
    at = m.relative[dst]
    length, line, col = c.struct.unpack('<QII', raw[8:])
    require((line, col) == LOCATIONS[dst] and (kind, addend) == (1, 0), 'location fields')
    expected = b'navigate.rs' if dst in (0x63fd858, 0x63fd888) else b'node.rs'
    require(path == m.read(at, length) + b'\0' and path[:-1].endswith(b'/btree/' + expected),
            'file path')
    return dict(raw=raw.hex(), pointer=at, file=path[:-1].decode(), line=line, column=col)


def compare(folder, m, eh, frames, prior):
    o = c.Objects(Objects(folder))
    code = (PRIOR / 'bodies.bin').read_bytes()
    names, result, data, got = {}, {}, {}, {}
    # Require the previous 14 body/relocation comparisons all at once.
    for row in prior['records']:
        va = row['start']
        e, idx, b = o.text(row['name'])
        at = row['source_offset']
        require(b == code[at:at+len(b)] and digest(b) == row['source_body_sha256'], 'prior body')
        native = m.read(va, len(b))
        refs, links = operands(native, va), o.links(e, idx)
        require(refs.keys() == links.keys() and native.hex() == row['target'], 'prior fields')
        c.place(b, va, refs.items(), native)
        edges, relocs = [], []
        for p, (kind, a, s) in sorted(links.items()):
            dst, name = refs[p], symbol(e, s)
            edges.append([p, name, dst])
            relocs.append(dict(offset=p, kind=kind, addend=a, width=4))
            if kind == 4:
                require(names.setdefault(dst, name) == name, 'parent reference')
            else:
                require(m.relative[dst] == prior['slots'][str(dst)], 'prior GOT destination')
        require(edges == row['edges'] and relocs == row['relocations'], 'prior relocations')
        meta = c.metadata(o, e, idx, b, m, eh, frames, va)
        require(json.loads(json.dumps(meta)) == row['unwind'], 'prior unwind')
    for va, length in SIZES.items():
        e, idx, b = o.text(names[va])
        native = m.read(va, length)
        refs, links = operands(native, va), o.links(e, idx)
        require(len(b) == length and refs.keys() == links.keys(), 'full body')
        controls(b, va, refs, native)
        edges = []
        for p, (k, a, s) in sorted(links.items()):
            dst, name = refs[p], symbol(e, s)
            require(a == -4, 'addend')
            if k == 9 and dst in EXTERNAL:
                require(EXTERNAL[dst] == name, 'dynamic symbol')
            elif k == 9:
                target, label = SLOTS[dst]
                require(label in name and m.relative[dst] == target, 'GOT')
                got[dst] = target
            elif k == 2:
                data[dst] = constant(m, o, e, s, dst)
            else:
                require(k == 4 and dst in (GUARD, RESUME) and names.setdefault(dst, name) == name,
                        'guard or unwind')
            edges.append([p, k, a, name, dst])
        result[va] = dict(name=names[va], source=b.hex(), target=native.hex(), edges=edges,
                          unwind=c.metadata(o, e, idx, b, m, eh, frames, va))
    require('DedupSortedIter' in names[GUARD] and names[RESUME] == '_Unwind_Resume', 'pair guard')
    require(set(LOCATIONS) <= data.keys() and len(data) == 9, 'panic sites')
    for x, y in TWINS:
        require(names[x] != names[y] and names[x].split('.llvm.')[0] == names[y].split('.llvm.')[0]
                and result[x]['source'] == result[y]['source']
                and result[x]['target'] != result[y]['target'], 'distinct promoted copies')
    for va, p, alt in [(NEXT, 931, 0x63fd888), (BULK, 2146, 0x63f8308)]:
        b = bytes.fromhex(result[va]['source'])
        native = bytes.fromhex(result[va]['target'])
        wrong = {**operands(native, va), p: alt}
        reject(lambda: c.place(b, va, wrong.items(), native))
    unequal = {}
    for va, size in [(0x150bad0, 501), (0x14c6f20, 452), (0x149bab0, 2055)]:
        e, idx, raw = o.text(names[va])
        target = m.read(va, frames[va]['end']-va)
        require(len(raw) == size != len(target), 'unequal helper')
        unequal[va] = dict(name=names[va], source=raw.hex(), target=target.hex(),
                           frame=frames[va], edges=[(p,k,a,symbol(e,s)) for p,(k,a,s)
                                                    in sorted(o.links(e,idx).items())])
    return dict(bodies=result, data=data, got=got, unequal=unequal)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    prior = (PRIOR/'census.json').read_bytes()
    previous = json.loads(prior)
    sha = digest(m.data)
    require(sha == previous['target_sha256'] == c.exits.v.LINK.BASE.TARGET_SHA, 'node #115')
    elf = c.ELFFile(c.BytesIO(m.data))
    eh = elf.get_section_by_name('.eh_frame')
    dyn = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] in EXTERNAL and r['r_info_type'] == 6 and r['r_addend'] == 0}
    require(imports == EXTERNAL, 'GLOB_DAT imports')
    _, entries = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in entries}
    require(routes(m, frames) == previous['caller_sha256'], 'alerter')
    a, b = [compare(d, m, eh, frames, previous) for d in (args.first, args.second)]
    require(a == b, 'two builds')
    for va in set(SIZES) | set(a['unequal']):
        end = frames[va]['end']
        require(SIZES.get(va, end-va) == end-va and
                [r for r in entries if r['start'] < end and va < r['end']] == [frames[va]], 'FDE')
    doc = dict(target_sha256=sha, prior_sha256=digest(prior), imports=imports, **a)
    raw = (json.dumps(doc, sort_keys=True, separators=(',', ':'))+'\n').encode()
    path = HERE / 'records.json'
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'replay')
    print('RE-012 #3927 node #115', sha, 'records', digest(raw))
    for va, row in a['bodies'].items():
        x, y = bytes.fromhex(row['source']), bytes.fromhex(row['target'])
        print(hex(va), 'raw', sum(i == j for i,j in zip(x,y,strict=True)),
              'fields', len(row['edges']), 'placed', len(y))
    for va, row in a['unequal'].items():
        print(hex(va), 'unequal', len(row['source'])//2, len(row['target'])//2)


if __name__ == '__main__':
    main()
