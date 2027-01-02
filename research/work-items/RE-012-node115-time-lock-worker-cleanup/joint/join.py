"""RE-012 #3927. Check the worker, removal and callback objects in one link."""
import argparse
import json
from pathlib import Path
import runpy

ROOT = Path('research/work-items')
P = ROOT / 'RE-012-node115-time-lock-worker-cleanup'
FU = ROOT / 'RE-009-node115-file-utils'
worker = runpy.run_path(str(P / 'census.py'))
c, require, reject, digest, controls, operands, symbol = (
    worker[k] for k in ('c', 'require', 'reject', 'digest', 'controls', 'operands', 'symbol'))
PAIR, OPT, REMOVE = worker['PAIR'], worker['OPT'], worker['REMOVE']
FILE, UNLINK, SHIM, FORCE, INIT = 0x1502b80, 0x5cad750, 0x1568980, 0x155fd80, 0x1568de0
DATA = {123: (0x64c2fb8, 24), 197: (0x64f01c0, 32),
        471: (0x63fe250, 40), 478: (0x63fe278, 24)}
IMPORTS = {0x64e0a38: 'unlink', 0x64dffc8: '__errno_location', 0x64df508: 'memcpy'}


class Units:
    def __init__(self, folder):
        self.deps = folder / 'target/release/deps'

    def glob(self, pattern):
        return [f for f in sorted(self.deps.glob('app-*.rcgu.o'))
                if any(p in f.name for p in ['.app.', '.base-', '.std-'])]


def data_object(o, name, va, size, m):
    (e, s), = [(elf, sym) for elf in {key[0] for key in o.relas}
            for sym in (elf.get_section_by_name('.symtab').get_symbol_by_name(name) or [])
            if isinstance(sym['st_shndx'], int)]
    idx = s['st_shndx']
    raw = e.get_section(idx).data()
    if size == 76:
        require(raw == m.read(va, size) + b'\0', 'path terminator')
        size += 1
    require(s['st_value'] == 0 and s['st_size'] == len(raw) == size and
            raw == m.read(va, size), 'object contents')
    slots = {}
    for p, (k, a, ref) in o.links(e, idx).items():
        require(k == 1 and a == 0 and raw[p:p+8] == bytes(8), 'absolute pointer')
        slots[p] = (symbol(e, ref), m.relative[va+p])
    return dict(va=va, raw=raw.hex(), slots=slots, name=name)


def compare(folder, m, eh, frames, old, previous):
    o = c.Objects(Units(folder))
    names = {PAIR: o.find('app..Pending'), OPT: o.find('Option$LT$app..Temp'),
             FILE: o.find('remove_file_if_exists'), UNLINK: o.find('6unlink')}
    records, data = {}, {}
    for va in (PAIR, OPT, FILE, UNLINK, SHIM, FORCE):
        e, idx, b = o.text(names[va])
        native = m.read(va, frames[va]['end'] - va)
        refs, links = operands(native, va), o.links(e, idx)
        require(len(b) == len(native) and links.keys() == refs.keys(), 'extent and fields')
        controls(b, va, refs, native)
        edges = []
        for p, (k, a, ref) in sorted(links.items()):
            label, dst = symbol(e, ref), refs[p]
            require(a == (20 if va == FILE and p in (197, 464) else -4), 'addend')
            if va == FILE:
                r, = [r for r in previous['relocations'] if r['offset'] == p]
                require((k, a, dst-a-4) == (r['type'], r['addend'], int(r['destination'], 16)),
                        'prior relocation')
                if p in DATA:
                    base, size = DATA[p]
                    require(k == 2 and dst-a-4 == base, 'base')
                    item = data[p] = data_object(o, label, base, size, m)
                    if p in (123, 478):
                        text, at = item['slots'][0]
                        n = int.from_bytes(bytes.fromhex(item['raw'])[8:16], 'little')
                        # The Rust source path is stored with a trailing NUL in the object.
                        literal = m.read(at, n)
                        item['literal'] = literal.decode()
                        data_object(o, text, at, n, m)
                    elif p == 471:
                        require(set(item['slots']) == {24, 32}, 'vtable')
                        for off, target in ((24, SHIM), (32, FORCE)):
                            names[target], addr = item['slots'][off]
                            require(addr == target, 'callback')
                    else:
                        names[INIT], addr = item['slots'][0]
                        require(addr == INIT and 'ARGUMENTS' in label, 'initializer')
                elif p in (442, 464):
                    require(label == data[197]['name'], 'same lazy object')
                elif p == 408:
                    require(dst == UNLINK and label == names[UNLINK], 'long path')
            elif va in (PAIR, OPT):
                row = old[va]
                prior, = [edge for edge in row['edges'] if edge[0] == p]
                expect = names[FILE] if dst == REMOVE else names[OPT] if dst == OPT else prior[1]
                require(dst == prior[2] and label == expect and
                        k == (9 if dst in worker['SLOTS'] else 4), 'worker symbol')
            if dst in IMPORTS:
                require(k == 9 and label == IMPORTS[dst], 'import')
            edges.append((p, k, a, label, dst, m.relative.get(dst) if k == 9 else None))
        if va in old:
            require(digest(b) == old[va]['source_body_sha256'], 'same worker code')
        if va == FILE:
            require(digest(b) == previous['source_body_sha256'], 'same removal code')
            reject(lambda: c.place(b, va, {**refs, 197: refs[442]}.items(), native))
        records[va] = dict(symbol=names[va], source=b.hex(), target=native.hex(), edges=edges,
                           unwind=c.metadata(o, e, idx, b, m, eh, frames, va))
    require(records[SHIM]['source'] == records[FORCE]['source'] and names[SHIM] != names[FORCE],
            'callback copies')
    _, _, init = o.text(names[INIT])
    target = m.read(INIT, frames[INIT]['end'] - INIT)
    require(len(init) == 222 and len(target) == 2364, 'initializer mismatch')
    return dict(records=records, data=data, unequal=dict(name=names[INIT], frame=frames[INIT],
                source=init.hex(), target=target.hex()))


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'two builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    old, prev = [json.loads(x.read_bytes()) for x in (P/'census.json', FU/'match.json')]
    require(sha == old['target_sha256'] == prev['target_sha256'] == c.exits.v.LINK.BASE.TARGET_SHA,
            'node #115')
    elf = c.ELFFile(c.BytesIO(m.data))
    eh, dyn = elf.get_section_by_name('.eh_frame'), elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] in IMPORTS and r['r_info_type'] == 6 and r['r_addend'] == 0}
    require(imports == IMPORTS and m.relative[REMOVE] == FILE, 'imports and removal')
    _, entries = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in entries}
    for va in (PAIR, OPT, FILE, UNLINK, SHIM, FORCE, INIT):
        require([r for r in entries if r['start'] < frames[va]['end'] and va < r['end']]
                == [frames[va]], 'unique FDE')
    previous, = [r for r in prev['records'] if r['start'] == FILE]
    a, b = [compare(d, m, eh, frames, {r['start']: r for r in old['records']}, previous)
            for d in (args.first, args.second)]
    require(a == b, 'repeatability')
    raw = (json.dumps(dict(target_sha256=sha, imports=imports, **a),
                      sort_keys=True, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('records.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'replay')
    print('RE-012 #3927 node #115', sha, 'records', digest(raw))
    for va, r in a['records'].items():
        x, y = bytes.fromhex(r['source']), bytes.fromhex(r['target'])
        print(hex(va), 'raw equal', sum(i == j for i,j in zip(x,y)), 'fields', len(r['edges']),
              'placed', len(y))
    print(hex(INIT), 'unequal', len(a['unequal']['source'])//2, len(a['unequal']['target'])//2)


if __name__ == '__main__':
    main()
