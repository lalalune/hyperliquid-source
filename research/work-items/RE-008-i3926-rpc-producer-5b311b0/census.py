"""RE-008 #3926. Specialized collection of filtered boxed RPC futures."""
import argparse
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
request = runpy.run_path('research/work-items/RE-008-i3926-rpc-call-5b279e0/census.py')
parent = request['parent']
g, uw, base, require, compare, digest = (parent[k] for k in ('g','uw','base','require','compare','digest'))
BOX, RPC, F, P, R = (parent[k] for k in ('BOX','RPC','FREE','PANIC','RESUME'))
BUILD, QUEUE, RESERVE = 0x5b311b0, 0x5b15ac0, 0x5963a10
MALLOC, COPY, OOM, ERROR = 0x64df480, 0x64df508, 0x64df490, 0x64df498
WINDOW_PREFIX = 'node115-re008-rpc-producer-'
g['SLOTS'].update({MALLOC: 0x6355830, COPY: 'memcpy', OOM: 0x141e251, ERROR: 0x141e264})
g['ROLES'].update({
    QUEUE: 'drop_in_place$LT$alloc..vec..Vec', RESERVE: 'do_reserve_and_handle',
    MALLOC: '_rjem_malloc', COPY: 'memcpy', OOM: 'handle_alloc_error', ERROR: 'handle_error',
})
g['EDGES'][BUILD] = [
    F, MALLOC, COPY, MALLOC, MALLOC, COPY, RESERVE, MALLOC, F, OOM, OOM, ERROR,
    BOX, P, BOX, RPC, F, QUEUE, P, P, RPC, R, F, R, P,
]


def functions(path):
    file, = path.glob('main.main.*-cgu.0.rcgu.o')
    obj = uw.Object(file.read_bytes())
    return {name: (obj, sec, n) for names, sec, pos, n in obj.functions() if pos == 0
            for name in names}


def producer(funcs):
    name, = [k for k in funcs if 'SpecFromIterNested' in k]
    return name


def trace(node, im, directory, sequence):
    funcs = functions(directory)
    root = producer(funcs)
    exe = uw.Image((directory/'main').read_bytes())
    with (directory/'main').open('rb') as fp:
        symbols = {(s.name, s['st_value']) for s in ELFFile(fp).get_section_by_name('.symtab').iter_symbols()
                   if s['st_shndx'] != 'SHN_UNDEF'}
    bindings, addresses = {BUILD: root}, {root: exe.symbols[root]}
    linked = SimpleNamespace(frame=exe.frame, symbols=addresses)
    for va in sequence:
        name = bindings[va]
        raw, row = g['measure'](node, im, funcs, linked, bindings, va, name)
        if va == BUILD:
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

    if directory.name == 'chain':
        obj, sec, n = funcs[bindings[request['T']]]
        expected = len(im.body(request['T']))
        require((n, expected) == (210, 136), 'timer control')
        print('chain timer', n, 'target', expected, digest(obj.section(sec)))
    return body, record


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    parent['q']['callers'](node, im)
    cs = parent['q']['cs']
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    args = [(i.address, i.mnemonic, i.op_str) for i in dis.disasm(im.body(0x5a79730), 0x5a79730)
            if 0x5a7a236 <= i.address < 0x5a7a262]
    require(args == [
        (0x5a7a236, 'mov', 'qword ptr [rsp + 0xa0], rsi'),
        (0x5a7a23e, 'mov', 'qword ptr [rsp + 0xa8], 2'),
        (0x5a7a24a, 'mov', 'qword ptr [rsp + 0xb0], rsi'),
        (0x5a7a252, 'mov', 'qword ptr [rsp + 0xb8], r8'),
        (0x5a7a25a, 'lea', 'rsi, [rsp + 0x80]')], 'caller count and captures')
    for addr, op, operands in args:
        print(hex(addr), op, operands)
    base['check_resume'](node, R)
    for slot in (MALLOC, OOM, ERROR, F, P, parent['A'], parent['B']):
        require(node.slots[slot] == hex(g['SLOTS'][slot]), 'slot')
        print('RELATIVE', hex(slot), node.slots[slot])
    with Path('artifacts/node/115/hl-node').open('rb') as fp:
        elf = ELFFile(fp)
        rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_offset'] == COPY]
        require(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and
                elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == 'memcpy', 'memcpy')
        print('GLOB_DAT', hex(COPY), 'memcpy')
    outer = (BUILD, QUEUE, BOX, RPC)
    g['ROLES'][request['CALL']] = 'main..Call'
    body, record = trace(node, im, path/'probe', outer)
    print('joint net-utils comparison')
    inner = tuple(request[k] for k in ('CALL', 'CONNECT', 'WRITE', 'READ', 'CLIENT', 'STREAM'))
    g['ROLES'][request['CALL']] = 'drop_in_place$LT$main..request..'
    joint, _ = trace(node, im, path/'chain', outer + inner)
    require(body == joint, 'producer changed')
    for label, size in [('first', 1193), ('local', 1048), ('offset', 1022)]:
        other = functions(path/label)
        obj, sec, n = other[producer(other)]
        require(n == size, label)
        print(label, n, digest(obj.section(sec)))
        if label == 'offset':
            require(sorted(obj.relocations(sec)) == [f['offset'] for f in record['relocations']], label)
            bad = compare(obj.section(sec), im.body(BUILD), record['relocations'])
            require(bad['non_relocation_difference_offsets'] == [90, 95, 445, 450], bad)
            print(label, bad)
    return body, dict(target_sha256=base['SHA'], records=[record])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == BUILD and row['end'] == BUILD+1022 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='Consensus boxed RPC queue producer (0x5b311b0)', start=BUILD, end=BUILD+1022,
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
