"""RE-005 #3912. Two tagged vote routes, one distinct unlinked collector body."""
import argparse
import json
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE = ROOT/'research/work-items'
xx = runpy.run_path(str(BASE/'RE-005-i3912-vote-map-xx/census.py'))
R, frame, require, digest, compare = (xx[k] for k in ('R', 'frame', 'require', 'digest', 'compare'))
load, upsert_windows = xx['load'], xx['upsert_windows']
STR = 0x57cf860
LOC, PANIC, SLOTS = xx['LOC'], xx['PANIC'], xx['SLOTS']
CALLS = dict(xx['CALLS'])
CALLS.update({0x5137a30: '4next', 0x53169a0: '9serialize'})
DESTS = [0x57ceba0, 0x64df480, 0x5137a30, 0x53169a0, STR, STR, 0x5324f50,
         0x5963650, 0x5963a10, 0x5963650, 0x5963a10, 0x5963650, 0x5963a10,
         0x5306e90, 0x64df4a0, LOC, PANIC, 0x64df498, 0x64df4a0, 0x63f0a50]


def separate(im, dest, symbol):
    if dest == STR:
        return xx['hip']['witness'](im, dest)
    if dest != 0x5137a30:
        return xx['separate'](im, dest, symbol)
    p = BASE/'RE-002-node115-wave20-mono-link'
    report = json.loads((p/'linked-comparison.json').read_bytes())
    row, = [r for r in report['records'] if r['id'].endswith('-5137a30')]
    off = row['offset']
    data = (p/'linked-code.bin').read_bytes()[off:off+row['length']]
    require(report['target_sha256'] == R.SHA and R.short(row['source_symbol']) == symbol
            and data == im.body(dest) and digest(data) == row['sha256'], 'placed B-tree next')
    return len(data)


def inspect(im, fs, addr, rel):
    symbol, incoming = xx['follow'](im, fs, addr)
    sequence = DESTS
    require(im.at(addr+0x1e0, 4) == bytes.fromhex('4d8d6518')
            and im.at(addr+0x255, 4) == im.at(addr+0x2f1, 4) == bytes.fromhex('c6043092')
            and im.at(addr+0x319, 16) == bytes.fromhex('48b80000000000000080493904247537')
            and im.at(addr+0x34a, 4) == bytes.fromhex('c60430c0'), 'value offset, pair and option')
    obj, code, refs = fs[symbol]
    edges = []
    with obj.open('rb') as file:
        elf = ELFFile(file)
        syms = xx['operands'](elf, symbol)
        for (m, sym), (field, (k, v)), dest in zip(syms, refs, sequence, strict=True):
            off = m['offset']
            kind = 9 if dest in SLOTS else 4 if dest in CALLS else 2
            require(m == field == dict(offset=off, kind=kind, width=4, addend=-4)
                    and code[off:off+4] == bytes(4) and im.operand(addr, off) == dest, 'collector field')
            edge = dict(offset=off, destination=dest)
            edges.append(edge)
            if dest == LOC:
                edge.update(symbol=xx['location'](elf, sym, im, rel))
            else:
                if sym['st_info']['type'] == 'STT_SECTION':
                    require(elf.get_section(sym['st_shndx']).name == '.text.'+v, 'local function')
                else:
                    require(sym.name == v, 'external function')
                require(k == 'symbol', 'call symbol')
                edge.update(symbol=R.short(v))
                if dest in SLOTS:
                    suffix, target = SLOTS[dest]
                    require(v.endswith(suffix) and rel[dest] == target, 'relative slot')
                    edge.update(binding=target)
                else:
                    require(CALLS[dest] in v, 'call family')
                    if dest == 0x63f0a50:
                        require(im.at(dest, 2) == b'\xff\x25', 'PLT')
                        edge.update(slot=im.operand(dest, 2))
                    else:
                        b, r = fs[v][1:]
                        c = compare(b, im.body(dest), [m for m, _ in r]) if len(b) == len(im.body(dest)) else {}
                        edge.update(source_size=len(b), target_size=len(im.body(dest)),
                                    source_hash=digest(b), target_hash=digest(im.body(dest)))
                        if c.get('relocation_qualified'):
                            edge.update(same_build_fixed=c['non_relocation_bytes'])
                        else:
                            edge.update(separate_equal=separate(im, dest, R.short(v)))
    require(len({e['slot'] for e in edges if 'slot' in e}) == 1, 'same unwind slot')
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        info, = [k for a, k, v in R.rows(elf.get_section_by_name('.rela.plt').data())
                 if a == edges[-1]['slot'] and v == 0]
        require(info & 0xffffffff == 7 and elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name
                == '_Unwind_Resume', 'unwind binding')
    return symbol, incoming, edges


def measure(directory, im):
    sec, = [s for s in im.sections if s['name'] == '.rela.dyn']
    rel = {a: v for a, k, v in R.rows(im.at(sec['address'], sec['size'])) if k == 8}
    require(rel[PANIC] == 0x1681da0 and im.at(im.operand(rel[PANIC], 10), 28) ==
            b'attempt to add with overflow', 'overflow helper')

    control = xx['extract'](directory/'retained')
    fs = xx['extract'](directory/'split')
    # Recheck the xx route as a control, without registering it again.
    prior, _ = xx['follow'](im, fs, 0x52ad1e0)
    xx['fixed'](im, 0x52ad1e0, fs[prior])
    rows, jobs, trials = [], [], {}
    for a, expected in [(0x529dbc0, 1570), (0x52a65d0, 1657)]:
        neg, _ = xx['follow'](im, control, a)
        bad = control[neg][1]
        require(len(bad) == expected, 'shared value control')
        trials[hex(a)] = dict(control_size=len(bad), control_sha256=digest(bad))
        name, incoming, edges = inspect(im, fs, a, rel)
        obj, code, refs = fs[name]
        masks = [m for m, _ in refs]
        c = compare(code, im.body(a), masks)
        require(c['relocation_qualified'] and len(code) == im.ends[a]-a == 1573, 'full collector')
        rows.append(dict(start=a, end=im.ends[a], source_offset=0, incoming=incoming,
                         symbol=R.short(name), source_body_sha256=digest(code), target_body_sha256=digest(im.body(a)),
                         relocations=masks, comparison=c, edges=edges))
        jobs.append((obj, name, a))
    left, right = [n for _, n, _ in jobs]
    require(left != right and fs[left][1] == fs[right][1], 'two symbols with equal unlinked code')
    require(rows[0]['relocations'] == rows[1]['relocations'] and rows[0]['edges'] == rows[1]['edges'],
            'same target operands and same helper comparison results')
    return dict(target_sha256=R.SHA, trials=trials, records=rows), code, jobs


def main():
    p = argparse.ArgumentParser()
    p.add_argument('build', type=Path, nargs=2)
    group = p.add_mutually_exclusive_group()
    group.add_argument('--record', action='store_true')
    group.add_argument('--register', action='store_true')
    args = p.parse_args()
    first, repeat = args.build
    require(__debug__ and first.resolve() != repeat.resolve(), 'builds')
    im = R.Image(R.NODE.read_bytes())
    print('Linux x86-64 node #115', R.SHA)
    doc, blob, jobs = measure(first, im)
    second, code, other = measure(repeat, im)
    require((second, code) == (doc, blob), 'repeat')
    for obj, name, addr in other:
        frame.unwind(im, obj, name, addr)
    print('Two builds agree. Two distinct symbols, one unlinked byte string, two disjoint target FDEs.')
    for addr, trial in doc['trials'].items():
        print(addr, trial)
    for row, (obj, name, addr) in zip(doc['records'], jobs, strict=True):
        c = row['comparison']
        print(hex(addr), hex(row['end']), c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'],
              'fixed', len(row['edges']), 'fields')
        for e in row['edges']:
            print(e['offset'], hex(e['destination']), e.get('literal') or e.get('symbol'),
                  e.get('source_size', ''), e.get('target_size', ''), end='')
            print(' same build' if 'same_build_fixed' in e else ' separate' if 'separate_equal' in e else ' differs' if 'source_size' in e else ' checked')
        frame.unwind(im, obj, name, addr)
        offset = row['source_offset']
        raw = im.body(addr)
        xx['mutations'](raw, blob[offset:offset+len(raw)], row)
    print('Rejected both extent changes per body and all', len(doc['records'])*len(blob), 'XOR-1 mutations.')
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    for path, data in [(body, blob), (proof, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.record:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(path.name, digest(data))
    if args.record:
        return
    pins = {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in (body, proof)}
    evidence = str(proof.relative_to(ROOT))
    windows = []
    registry = load()
    for i, row in enumerate(doc['records']):
        a, b = row['start'], row['end']
        w = dict(id=f'node115-aw-vote-text-map-{a:x}', component='action-wire', dependency='vendored-crates', target='node115',
                 start=a, end=b, label='VoteGlobalAction '+row['incoming']['label']+' MessagePack collect_seq',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, rmp-serde 1.3.0 and rmp 0.8.14',
                 boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA check',
                 evidence=evidence, source=dict(path=str(body.relative_to(ROOT)), encoding='binary',
                 offset=row['source_offset'], body_sha256=row['source_body_sha256']),
                 relocations=dict(path=evidence, pointer=['records', i, 'relocations']))
        hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < b and r['end'] > a]
        require(hits == [w] or (args.register and not hits), 'occupied')
        windows.append(w)
    if args.register:
        upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
