"""RE-008 #3926. Follow the timeout into the suspended RPC request."""
import argparse
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
parent = runpy.run_path('research/work-items/RE-008-i3926-rpc-timeout-5b0aa00/census.py')
g, uw, base, require, compare, digest = (parent[k] for k in ('g','uw','base','require','compare','digest'))
CALL, RPC = parent['CALL'], parent['RPC']
WINDOW_PREFIX = 'node115-re008-rpc-call-'
A, B, T, S, H, F, P, R = (parent[k] for k in ('A','B','TIMER','SLEEP','HANDLE','FREE','PANIC','RESUME'))
CONNECT, WRITE, READ, CLIENT, STREAM = 0x5b28d00, 0x5b270c0, 0x5b26c40, 0x5b20230, 0x5b26b00
ERR, CLOSE, POLL, REG, TRAFFIC, COMP = 0x5b1c0b0, 0x64dfe78, 0x4ee5320, 0x5b23530, 0x5b24790, 0x5b1fbb0
g['SLOTS'][CLOSE] = 'close'
g['ROLES'].update({
    CALL: 'drop_in_place$LT$main..request..', ERR: 'io..error..Error', CLOSE: 'close',
    POLL: 'PollEvented', REG: 'registration..Registration', TRAFFIC: 'asynchronous..Traffic',
    COMP: 'asynchronous..Compression', STREAM: 'Option$LT$net_utils..tcp..asynchronous..Stream',
    CONNECT: '..connect..', WRITE: 'write_body', READ: 'FrameRead', CLIENT: 'client..Client$',
})
g['EDGES'].update({
    CALL: [CONNECT, READ, CONNECT, A, READ, A, B, T, B, T, WRITE, WRITE, A, B, T, F, F,
           STREAM, F, S, P, T, P, T, P, F, T, P, S, P, S, P, F, CLIENT, P, F, R],
    CONNECT: [ERR, CLOSE, POLL, CLOSE, REG, ERR, CLOSE, REG, ERR, R, P, P, R, R],
    WRITE: [A, B, T, F, F, T, P, F, F, R],
    READ: [A, A, B, T, F, B, T, T, P, T, P, R, F, R],
    CLIENT: [STREAM, F, F, R],
    STREAM: [POLL, CLOSE, REG, TRAFFIC, TRAFFIC, COMP, COMP, CLOSE, REG, TRAFFIC, TRAFFIC,
             COMP, COMP, R, P, P],
})


def functions(path, unit):
    file, = path.glob(f'main.main.*-cgu.{unit}.rcgu.o')
    obj = uw.Object(file.read_bytes())
    return {name: (obj, sec, n) for names, sec, pos, n in obj.functions() if pos == 0
            for name in names}


def promoted(path):
    funcs = functions(path, 1)
    name, = [k for k in funcs if g['ROLES'][CALL] in k and '.llvm.' in k]
    return name, funcs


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

    # The outer timeout packet fixes three separate ownership locations.
    report = json.loads((HERE.parent/'RE-008-i3926-rpc-timeout-5b0aa00/census.json').read_bytes())
    caller, = report['records']
    require(caller['start'] == RPC and caller['target_body_sha256'] == digest(im.body(RPC)), 'timeout')
    for addr in (0x5b0aa2f, 0x5b0aa50, 0x5b0aa66):
        require(im.operand(RPC, addr+1-RPC) == CALL, 'timeout edge')
        print('timeout edge', hex(addr), im.at(addr, 5).hex(), hex(CALL))

    sequence = (CALL, CONNECT, WRITE, READ, CLIENT, STREAM, T, S, H)
    root, funcs = promoted(path/'probe')
    print('promoted request')
    body, record, exe = trace(node, im, path/'probe', root, funcs, sequence)
    # Retaining the RPC timeout forces the boxed destructor to call it.
    chain = functions(path/'chain', 1)
    box = parent['BOX']
    owner, = [k for k in chain if g['ROLES'][box] in k and '.llvm.' in k]
    print('boxed owner with outlined RPC')
    repeated, _, _ = trace(node, im, path/'chain', owner, chain, (box, RPC, *sequence))
    require(repeated == body, 'different request body in owner probe')
    other = functions(path/'probe', 0)
    local = root.split('.llvm.')[0]
    # The boxed cleanup in unit 1 reaches the promoted copy, but the
    # standalone timeout in unit 0 reaches a different local copy.
    for unit, mapping, fragment, child, count in [
        (1, funcs, 'drop_in_place$LT$alloc..boxed..Box', root, 2),
        (0, other, 'drop_in_place$LT$main..rpc..', local, 3),
    ]:
        owner, = [k for k in mapping if fragment in k]
        obj, sec, n = mapping[owner]
        addr = exe.symbols[owner]
        actual = exe.body(addr, n)
        offsets = [offset for offset, (kind, index, _) in sorted(obj.relocations(sec).items())
                   if kind == 4 and g['symbol'](obj, index) == child]
        require(len(offsets) == count and all(base['destination'](actual, addr, off) == exe.symbols[child]
                                              for off in offsets), 'owner binding')
        print('unit', unit, owner, n, offsets, child)
    automatic, default = promoted(path/'default')
    for label, source, size in [('local', other[local], 1260), ('default', default[automatic], 1224)]:
        obj, sec, n = source
        require(n == size, label)
        print(label, n, digest(obj.section(sec)))
    name, longer = promoted(path/'longer')
    obj, sec, n = longer[name]
    require(n == len(body) and sorted(obj.relocations(sec)) == [f['offset'] for f in record['relocations']],
            'layout control')
    bad = compare(obj.section(sec), im.body(CALL), record['relocations'])
    require(bad['non_relocation_difference_offsets'] == [7, 23], bad['non_relocation_difference_offsets'])
    print('longer', n, digest(obj.section(sec)), bad['non_relocation_difference_offsets'])
    return body, dict(target_sha256=base['SHA'], records=[record])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == CALL and row['end'] == CALL+1284 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(CALL, 'x'), component='consensus', target='node115',
                  label='Consensus RPC request future drop (0x5b279e0)', start=CALL, end=CALL+1284,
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
