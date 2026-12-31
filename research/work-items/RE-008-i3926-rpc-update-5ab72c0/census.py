"""RE-008 #3926. RPC update channel construction and staged cleanup."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
init = runpy.run_path('research/work-items/RE-008-i3926-channel-init-5a442b0/census.py')
g, uw, base, require, compare, digest = (init[k] for k in ('g', 'uw', 'base', 'require', 'compare', 'digest'))
RESUME, PANIC = g['RESUME'], g['PANIC']
WINDOW_PREFIX = 'node115-re008-rpc-update-'
BUILD, RX, TX, INNER = 0x5ab72c0, 0x5a3ce10, 0x5a3c560, 0x5a444e0
ALLOC, ALIGNED, COPY, FAIL = 0x64df480, 0x64df590, 0x64df508, 0x64df490
SLOW, CLOSE = 0x64e72e8, 0x5aab0d0
g['EDGES'][BUILD] = [ALLOC, ALIGNED, COPY, ALLOC, FAIL, FAIL, FAIL, RX, TX, PANIC, INNER, RESUME, PANIC]
g['EDGES'][RX] = [CLOSE, SLOW, SLOW, RESUME, PANIC]
g['SLOTS'].update({ALLOC: 0x6355830, ALIGNED: 0x63577f0, COPY: 'memcpy', FAIL: 0x141e251,
                   SLOW: 0x5a8d490, 0x64e74b0: 0x5a79040})
g['ROLES'].update({ALLOC: '_rjem_malloc', ALIGNED: '_rjem_mallocx', COPY: 'memcpy', FAIL: 'handle_alloc_error',
                   RX: 'UnboundedReceiver', TX: 'UnboundedSender', INNER: 'ArcInner', SLOW: '9drop_slow',
                   CLOSE: 'chan..Rx'})


def inputs(node, im):
    init['callers'](node, im)
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    block = [(hex(i.address), i.mnemonic, i.op_str) for i in dis.disasm(im.at(0x4faf71d, 25), 0x4faf71d)]
    print(block)
    require(im.operand(0x4faf560, 0x4faf720-0x4faf560) == 0x91998a and
            block[0][1] == 'lea' and block[0][2].startswith('rsi, [rip ') and
            [r[1:] for r in block[1:]] == [('lea', 'rdi, [rsp + 0xa0]'), ('mov', 'edx, 0xa'),
                                           ('mov', 'ecx, 0x1388')], 'channel arguments')
    require(im.at(0x91998a, 10) == b'rpc update', 'label')
    print('0x91998a', im.at(0x91998a, 10), 0x1388)
    base['check_resume'](node, RESUME)
    for slot in [ALLOC, ALIGNED, FAIL, SLOW, PANIC, 0x64e74b0]:
        require(node.slots[slot] == hex(g['SLOTS'][slot]), hex(slot))
        print('RELATIVE', hex(slot), node.slots[slot])
    with Path('artifacts/node/115/hl-node').open('rb') as fp:
        elf = ELFFile(fp)
        r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
        require(r['r_info_type'] == 6 and r['r_addend'] == 0 and
                elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == 'memcpy', 'memcpy')
        print('GLOB_DAT', hex(COPY), 'memcpy')


def functions(path):
    result = {}
    for file in sorted(path.glob('server.server.*.rcgu.o')):
        obj = uw.Object(file.read_bytes())
        for names, sec, pos, n in obj.functions():
            if pos == 0:
                for name in names:
                    require(name not in result, name)
                    result[name] = (obj, sec, n)
    return result


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    inputs(node, im)
    funcs = functions(path/'probe')
    linked = uw.Image((path/'probe/server').read_bytes())
    name, = [k for k in funcs if 'server7channel' in k]
    bindings = {BUILD: name}
    records = []
    for va in [BUILD, RX]:
        sym = bindings[va]
        data, row = g['measure'](node, im, funcs, linked, bindings, va, sym)
        if va == BUILD:
            raw = data
            records.append(row)
        addr = linked.symbols[sym]
        actual = linked.body(addr, len(data))
        require(compare(actual, im.body(va), row['relocations'])['relocation_qualified'], 'linked')
        for field, dest in zip(row['relocations'], row['destinations'], strict=True):
            if field['kind'] == 4 and dest != RESUME:
                ref = bindings[dest]
                require(base['destination'](actual, addr, field['offset']) == linked.symbols[ref], ref)
                obj, sec, length = funcs[ref]
                print('boundary', ref, length, digest(obj.section(sec)), hex(dest),
                      len(im.body(dest)), digest(im.body(dest)))
    require(len(set(bindings.values())) == len(bindings), 'symbol reuse')
    for kind in ['nonzero', 'four']:
        control = functions(path/kind)
        sym, = [k for k in control if 'server7channel' in k]
        obj, sec, n = control[sym]
        fields = records[0]['relocations']
        require(n == 517 and sorted(obj.relocations(sec)) == [x['offset'] for x in fields], 'control fields')
        offsets = compare(obj.section(sec), im.body(BUILD), fields)['non_relocation_difference_offsets']
        diff = uw.differences(obj.frame(sec, 0), node.frame(BUILD))
        print(kind, n, digest(obj.section(sec)), offsets, diff, obj.frame(sec, 0)['cfa'].hex())
        if kind == 'four':
            require(obj.section(sec) == raw and diff == ['cfa'], 'unwind control')
        else:
            require(offsets == [338] and not diff, 'count control')
    return raw, dict(target_sha256=base['SHA'], records=records)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == BUILD and row['end'] == BUILD+517 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='Consensus RPC update channel constructor (0x5ab72c0)', start=BUILD, end=BUILD+517,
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
