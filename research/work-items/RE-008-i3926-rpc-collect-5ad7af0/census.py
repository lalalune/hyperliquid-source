"""RE-008 #3926. Collect the RPC queue and follow its consuming iterator."""
import argparse
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
parent = runpy.run_path('research/work-items/RE-008-i3926-rpc-call-5b279e0/census.py')
g, uw, base, require, compare, digest, functions = (
    parent[k] for k in ('g', 'uw', 'base', 'require', 'compare', 'digest', 'functions'))
A, B, F, P, R = (parent[k] for k in ('A', 'B', 'F', 'P', 'R'))
WINDOW_PREFIX = 'node115-re008-rpc-collect-'
COLLECT, ITER, BOX = 0x5ad7af0, 0x59d0e90, 0x594bfe0
RESERVE, QUEUE, CALL, TIMER, SLEEP = 0x5963a10, 0x5b15ac0, 0x5958ef0, 0x59564d0, 0x5952040
ENTRY, HANDLE = 0x64dfe40, 0x5953bf0
MOVE, COPY = 0x64df568, 0x64df508
TARGETS = {COLLECT: ('collect boxed queue', 345), ITER: ('consuming iterator drop', 169),
           BOX: ('boxed timeout cleanup', 259)}
g['SLOTS'].update({MOVE: 'memmove', COPY: 'memcpy'})
g['ROLES'].update({
    COLLECT: 'SpecFromIter', ITER: 'into_iter..IntoIter', BOX: 'drop_in_place$LT$alloc..boxed..Box',
    HANDLE: 'scheduler..Handle', RESERVE: 'do_reserve_and_handle', QUEUE: 'drop_in_place$LT$alloc..vec..Vec',
    CALL: 'main..request..', TIMER: 'Option$LT$tokio..runtime..Timer',
    SLEEP: 'time..sleep..Sleep', MOVE: 'memmove', COPY: 'memcpy',
})
g['EDGES'].update({
    COLLECT: [ITER, MOVE, RESERVE, COPY, ITER, P, QUEUE, R, P],
    TIMER: [ENTRY, A, B, HANDLE, R, P], SLEEP: [A, B, TIMER, TIMER, R, P],
    HANDLE: [A, B],
    ITER: [BOX, F, BOX, F, R, P],
    BOX: [CALL, F, CALL, A, B, TIMER, TIMER, P, SLEEP, P, F, R],
})


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    parent['parent']['q']['callers'](node, im)
    base['check_resume'](node, R)
    for slot in (F, P, A, B, ENTRY):
        require(node.slots[slot] == hex(g['SLOTS'][slot]), 'slot')
        print('relative', hex(slot), node.slots[slot])
    with Path('artifacts/node/115/hl-node').open('rb') as fp:
        elf = ELFFile(fp)
        imports = {r['r_offset']: elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
                   for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                   if r['r_offset'] in (MOVE, COPY) and r['r_info_type'] == 6 and not r['r_addend']}
        require(imports == {MOVE: 'memmove', COPY: 'memcpy'}, 'GLOB_DAT')
        print('GLOB_DAT', imports)
    directory = path/'probe'
    units = [functions(directory, unit) for unit in range(4)]
    zero, two = units[0], units[2]
    root, = [name for name in zero if 'SpecFromIter' in name]
    exe = uw.Image((directory/'main').read_bytes())
    with (directory/'main').open('rb') as fp:
        symbols = {(s.name, s['st_value']) for s in ELFFile(fp).get_section_by_name('.symtab').iter_symbols()
                   if s['st_shndx'] != 'SHN_UNDEF'}
    bindings, addresses = {COLLECT: root}, {root: exe.symbols[root]}
    linked = SimpleNamespace(frame=exe.frame, symbols=addresses)
    records, bodies = [], bytearray()
    for va in (*TARGETS, TIMER, SLEEP, HANDLE):
        length = len(im.body(va))
        name = bindings[va]
        funcs = zero if va == COLLECT else two
        if va not in TARGETS and name not in funcs:
            funcs, = [unit for unit in units if name in unit]
        raw, row = g['measure'](node, im, funcs, linked, bindings, va, name)
        addr = addresses[name]
        actual = exe.body(addr, length)
        require(len(raw) == length and compare(actual, im.body(va), row['relocations'])['relocation_qualified'],
                'linked')
        for field, dest in zip(row['relocations'], row['destinations'], strict=True):
            if field['kind'] == 4 and dest != R:
                child = bindings[dest]
                at = base['destination'](actual, addr, field['offset'])
                require((child, at) in symbols and addresses.setdefault(child, at) == at, 'linked edge')
        if va not in TARGETS:
            continue
        row['source_offset'] = len(bodies)
        records.append(row)
        bodies.extend(raw)
    require(len(set(bindings.values())) == len(bindings), 'alias')
    for dest in (RESERVE, QUEUE, CALL):
        func = bindings[dest]
        choices = [unit[func] for unit in units if func in unit]
        print('boundary', hex(dest), func, 'target', len(im.body(dest)), digest(im.body(dest)),
              'objects', [(n, digest(obj.section(sec))) for obj,sec,n in choices])

    high, = [(obj, sec, n) for k, (obj, sec, n) in functions(path/'high', 0).items() if 'SpecFromIter' in k]
    obj, sec, n = high
    require(n == 319, 'threshold control')
    print('threshold', n, digest(obj.section(sec)))
    wider = functions(path/'longer', 2)
    obj, sec, n = next(v for k, v in wider.items() if g['ROLES'][BOX] in k)
    fields = records[-1]['relocations']
    require(n == 259 and sorted(obj.relocations(sec)) == [f['offset'] for f in fields], 'wider fields')
    bad = compare(obj.section(sec), im.body(BOX), fields)
    require(not bad['relocation_qualified'] and bad['non_relocation_difference_offsets'] == [10, 11, 70, 236],
            'wider payload')
    print('wider', n, digest(obj.section(sec)), bad['non_relocation_difference_offsets'])
    return bytes(bodies), dict(target_sha256=base['SHA'], records=records)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    for i, (row, (va, (label, n))) in enumerate(zip(records, TARGETS.items(), strict=True)):
        require(row['start'] == va and row['end'] == va+n and row['comparison']['relocation_qualified'], label)
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='consensus', target='node115',
                            label=f'Consensus RPC queue ({label})', start=va, end=va+n,
                            target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                            source=dict(path=body, encoding='binary', offset=row['source_offset'],
                                        body_sha256=row['source_body_sha256']),
                            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                            relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
