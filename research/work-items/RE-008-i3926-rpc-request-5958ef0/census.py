"""RE-008 #3926. Independent sibling of the suspended request at 0x5b279e0."""
import argparse
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
parent = runpy.run_path('research/work-items/RE-008-i3926-rpc-timeout-5b0aa00/census.py')
g, uw, base, require, compare, digest = (parent[k] for k in ('g','uw','base','require','compare','digest'))
CALL, BOX = 0x5958ef0, 0x594bfe0
WINDOW_PREFIX = 'node115-re008-rpc-request-'
A, B, T, S, H, F, P, R = (parent[k] for k in ('A','B','TIMER','SLEEP','HANDLE','FREE','PANIC','RESUME'))
CONNECT, WRITE, READ, CLIENT = 0x5959dd0, 0x59587d0, 0x5958200, 0x5954270
T, S, H = 0x59564d0, 0x5952040, 0x5953bf0
ERR, CLOSE, POLL, REG, TRAFFIC, COMP = 0x5951a20, 0x64dfe78, 0x4ee5320, 0x5955940, 0x5956560, 0x5953da0
g['SLOTS'][CLOSE] = 'close'
g['ROLES'].update({
    CALL: 'drop_in_place$LT$main..request..', ERR: 'io..error..Error', CLOSE: 'close',
    POLL: 'PollEvented', REG: 'registration..Registration', TRAFFIC: 'asynchronous..Traffic',
    COMP: 'asynchronous..Compression', T: 'Option$LT$tokio..runtime..Timer',
    S: 'time..sleep..Sleep', H: 'scheduler..Handle',
    CONNECT: '..connect..', WRITE: 'write_body', READ: 'FrameRead', CLIENT: 'client..Client$',
})
g['EDGES'].update({
    CALL: [CONNECT, READ, CONNECT, A, READ, A, B, T, B, T, WRITE, WRITE, A, B, T, F, F,
           CLIENT, S, P, T, P, T, P, F, T, P, S, P, S, P, F, CLIENT, R, P],
    CONNECT: [ERR, CLOSE, POLL, CLOSE, REG, ERR, CLOSE, REG, ERR, R, P, P, R, R],
    WRITE: [A, B, T, F, F, T, P, R, F, F, R],
    READ: [A, A, B, T, F, B, T, T, P, T, P, R, F, R],
    CLIENT: [POLL, CLOSE, REG, TRAFFIC, TRAFFIC, COMP, COMP, F, CLOSE, REG, TRAFFIC,
             TRAFFIC, COMP, COMP, F, R, P, P],
    T: [parent['ENTRY'], A, B, H, R, P], H: [A, B], S: [A, B, T, T, R, P],
})


def functions(path, unit):
    file, = path.glob(f'main.main.*-cgu.{unit}.rcgu.o')
    obj = uw.Object(file.read_bytes())
    return {name: (obj, sec, n) for names, sec, pos, n in obj.functions() if pos == 0
            for name in names}


def request(funcs, promoted=False):
    name, = [k for k in funcs if g['ROLES'][CALL] in k and ('.llvm.' in k) == promoted]
    return name


def trace(node, im, directory, root, funcs, sequence):
    exe = uw.Image((directory/'main').read_bytes())
    with (directory/'main').open('rb') as fp:
        symbols = {(s.name, s['st_value']) for s in ELFFile(fp).get_section_by_name('.symtab').iter_symbols()
                   if s['st_shndx'] != 'SHN_UNDEF'}
    # Local symbols can repeat in different CGUs. Resolve every helper through
    # its own linked edge before using that address for frame checks.
    addresses = {root: exe.symbols[root]}
    bindings = {sequence[0]: root}
    linked = SimpleNamespace(frame=exe.frame, symbols=addresses)
    for va in sequence:
        name = bindings[va]
        raw, row = g['measure'](node, im, funcs, linked, bindings, va, name)
        if va == CALL:
            body, record = raw, row
        addr = addresses[name]
        actual = exe.body(addr, len(raw))
        require(compare(actual, im.body(va), row['relocations'])['relocation_qualified'], 'linked')
        for field, dest in zip(row['relocations'], row['destinations'], strict=True):
            if field['kind'] == 4 and dest != R:
                child = bindings[dest]
                at = base['destination'](actual, addr, field['offset'])
                require((child, at) in symbols and addresses.setdefault(child, at) == at, 'linked edge')
    require(len(set(bindings.values())) == len(bindings), 'symbol alias')
    return body, record, exe


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    parent['q']['callers'](node, im)
    base['check_resume'](node, R)
    for slot in (F, P, A, B, parent['ENTRY']):
        require(node.slots[slot] == hex(g['SLOTS'][slot]), 'slot')
        print('relative', hex(slot), node.slots[slot])
    with Path('artifacts/node/115/hl-node').open('rb') as fp:
        elf = ELFFile(fp)
        rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_offset'] == CLOSE]
        require(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and
                elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == 'close', 'close')
        print('GLOB_DAT', hex(CLOSE), 'close')

    queue = HERE.parent/'RE-008-i3926-rpc-collect-5ad7af0/census.json'
    caller, = [r for r in json.loads(queue.read_bytes())['records'] if r['start'] == BOX]
    require(caller['target_body_sha256'] == digest(im.body(BOX)), 'boxed caller')
    for addr in (0x5ad7b90, 0x5ad7c21, 0x59d0ebc, 0x59d0f0c, 0x594c020, 0x594c048):
        start, dest = ((0x5ad7af0, 0x59d0e90) if addr >= 0x5ad7af0 else
                       (0x59d0e90, BOX) if addr >= 0x59d0e90 else (BOX, CALL))
        require(im.at(addr, 1) == b'\xe8' and im.operand(start, addr+1-start) == dest, 'RPC path')
        print(hex(addr), im.at(addr, 5).hex(), hex(dest))
    funcs = functions(path/'probe', 1)
    root = request(funcs)
    sequence = (CALL, CONNECT, WRITE, READ, CLIENT, T, S, H)
    body, record, exe = trace(node, im, path/'probe', root, funcs, sequence)
    # Distinguish equal cleanup roles from a joint link across both callers.
    alternate = functions(path/'probe', 0)
    other = request(alternate, True)
    box, = [n for n in alternate if 'ptr84drop_in_place$LT$alloc..boxed..Box' in n]
    obj, sec, n = alternate[box]
    offsets = [k for k, (_, i, _) in sorted(obj.relocations(sec).items()) if g['symbol'](obj, i) == other]
    linked = exe.body(exe.symbols[box], n)
    require(offsets == [65, 105] and all(base['destination'](linked, exe.symbols[box], off)
            == exe.symbols[other] for off in offsets), 'promoted caller')
    print('separate Box', box, offsets, other)
    extra = functions(path/'extra', 0)
    for label, source, size in [('promoted', alternate[other], 1224), ('extra units', extra[request(extra)], 1200)]:
        obj, sec, n = source
        require(n == size, label)
        print(label, n, digest(obj.section(sec)))
    longer = functions(path/'longer', 1)
    obj, sec, n = longer[request(longer)]
    require(n == len(body) and sorted(obj.relocations(sec)) == [f['offset'] for f in record['relocations']],
            'layout control')
    bad = compare(obj.section(sec), im.body(CALL), record['relocations'])
    require(bad['non_relocation_difference_offsets'] == [7, 19], bad)
    print('longer', n, digest(obj.section(sec)), bad['non_relocation_difference_offsets'])
    return body, dict(target_sha256=base['SHA'], records=[record])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == CALL and row['end'] == CALL+1206 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(CALL, 'x'), component='consensus', target='node115',
                  label='Consensus RPC request future drop (0x5958ef0)', start=CALL, end=CALL+1206,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                  source=dict(path=body, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, report: census_sha})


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
