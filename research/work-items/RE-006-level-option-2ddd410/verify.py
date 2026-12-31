"""MIT. RE-006. Static ThinLTO Option<Level> cleanup comparison for node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = ROOT / 'research/work-items'
REL = 'research/work-items/RE-006-level-option-2ddd410'
PREFIX = 'node115-re006-level-option-'
spec = importlib.util.spec_from_file_location('level', PACKETS / 'RE-006-level-conversion-2343820/verify.py')
level = importlib.util.module_from_spec(spec)
spec.loader.exec_module(level)
v, check, sha = level.v, level.check, level.sha
CRATE = level.RANGE
ALLOC = PACKETS / 'RE-002-node115-alloc-ring-row-units/probe.rs'
INPUTS = [ALLOC, CRATE/'main.rs', CRATE/'roots.rs', CRATE/'mymap.rs']
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '-O', '-Coverflow-checks=yes', '-Awarnings']


def build(units, reverse=False):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        out = Path(tmp)
        allocator, main, roots, mymap = [p.read_text() for p in INPUTS]
        first = '    pub ring: VecDeque<RingEntry>,\n'
        second = '    pub priorities: L1Map<PriorityKey, usize>,\n'
        check(roots.count(first + second) == 1, 'field order')
        if not reverse:
            roots = roots.replace(first + second, second + first)
        main = (allocator.split('#[allow(dead_code)]')[0] + main.split('#[global_allocator]')[0]
                + '#[unsafe(no_mangle)] pub fn retain()' + main.split('fn main()')[1])
        for name, source in [('main', main), ('roots', roots), ('mymap', mymap)]:
            (out / (name + '.rs')).write_text(source)
        flags = FLAGS + [f'-Ccodegen-units={units}']
        subprocess.run(flags + ['--crate-type=rlib', '--crate-name=foundation_map_replay', 'roots.rs'],
                       check=True, cwd=out)
        subprocess.run(flags + ['--crate-type=staticlib', '-Csave-temps', '-Clto=thin', '--extern',
                                'foundation_map_replay=libfoundation_map_replay.rlib', 'main.rs'],
                       check=True, cwd=out)
        objects = sorted(out.glob('main.foundation_map_replay*.o'))

        def find(needle):
            hits = []
            for path in objects:
                with path.open('rb') as f:
                    elf = v.ELFFile(f)
                    for idx, sec in enumerate(elf.iter_sections()):
                        if sec.name.startswith('.text.') and needle in sec.name:
                            hits.append(dict(body=sec.data().hex()) if reverse else extract(elf, idx, sec))
            result, = hits
            return result

        obj = find('drop_in_place$LT$core..option..Option$LT$foundation_map_replay..Level$GT$')
        if units == 8 and not reverse:
            helper, = [r['symbol'] for r in obj['fields'] if '10dying_next' in r['symbol']]
            obj['iterator'] = find(helper)
        return obj


def extract(elf, idx, sec):
    refs = elf.get_section_by_name('.rela.eh_frame')
    syms = elf.get_section(refs['sh_link'])
    frames = elf.get_section(refs['sh_info']).data()
    locs = {syms.get_symbol(r['r_info_sym'])['st_shndx']: r['r_offset'] for r in refs.iter_relocations()
            if r['r_info_type'] == 2 and not r['r_addend']}
    off = locs[idx]
    cie = off - 4 - level.word(frames, off - 4)
    exc = elf.get_section_index('.gcc_except_table.' + sec.name[6:])
    check(locs[exc] == off + 9, 'LSDA relocation')
    fields = []
    refs = elf.get_section_by_name('.rela' + sec.name)
    syms = elf.get_section(refs['sh_link'])
    for r in refs.iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        name = s.name or elf.get_section(s['st_shndx']).name
        item = dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'], symbol=name)
        if item['kind'] == 2:
            data = elf.get_section(s['st_shndx'])
            check(not s['st_value'], 'data offset')
            item['data'] = data.data().hex()
            if data.name.startswith('.data.rel.ro'):
                table = elf.get_section_by_name('.rela' + data.name)
                ref, = table.iter_relocations()
                sym = elf.get_section(table['sh_link']).get_symbol(ref['r_info_sym'])
                check((ref['r_offset'], ref['r_info_type'], ref['r_addend']) ==
                      (0, 1, 0), 'path relocation')
                item['path'] = elf.get_section(sym['st_shndx']).data()[sym['st_value']:][:level.word(data.data(), 8)].decode()
        fields.append(item)
    return dict(symbol=sec.name, body=sec.data().hex(), fields=fields,
                cie=level.record(frames, cie).hex(), frame=level.record(frames, off - 8).hex(),
                lsda=elf.get_section(exc).data().hex())


DROP, ITER = 0x2ddd410, 0x2447830
FREE, FAIL = 0x635de30, 0x1680c10


def route():
    parent, remove = 0x23ce3e0, 0x2dcb770
    ins = level.code(parent)
    v.expect(ins, 0x1d30, f'call {remove:#x}')
    v.expect(ins, 0x1d35, 'cmp dword ptr [rsp + 0x220], 2')
    check(0x1d30 in v.reachable(parent, ins, [0]), 'parent path')
    for k, name, line, col in [(0x17fb, b'book_orders.rs', 137, 44), (0x1fd9, b'level.rs', 32, 54)]:
        i = ins[k]
        check(i.mnemonic == 'lea' and i.operands[1].mem.base == v.cs.x86.X86_REG_RIP, 'file reference')
        loc = i.address + i.size + i.operands[1].mem.disp
        path = b'l1/src/book/' + name
        check(v.data('.rodata', level.relative[loc], len(path)) == path and
              v.data('.data.rel.ro', loc + 8, 16) == struct.pack('<QII', len(path), line, col), 'book file')
        print(hex(parent), '+', hex(k), hex(loc), path.decode(), line, col)
    ins = level.code(remove)
    rows = v.pads(v.fde(remove)[1])
    check(rows == [(0x355, 0x36a, 0x480, 0), (0x3ee, 0x3fb, 0x468, 0),
                   (0x483, 0x48b, 0x493, 1)], 'caller pads')
    normal = v.reachable(remove, ins, [0])
    for k, dst in [(0x99, 0x24c8ac0), (0x365, 0x236ca30), (0x3f6, 0x2480ed0)]:
        v.expect(ins, k, f'call {dst:#x}')
        check(k in normal, 'normal edge')
        if k != 0x3f6:
            v.registered(dst, 'orderbook')
    v.expect(ins, 0x483, 'mov rdi, rsp')
    v.expect(ins, 0x486, f'call {DROP:#x}')
    v.expect(ins, 0x48e, f'call {v.resume:#x}')
    check(0x486 not in normal and all(0x486 in v.reachable(remove, ins, [pad])
                                      for pad in (0x468, 0x480)), 'cleanup only')
    print(f'{parent:#x}+0x1d30 -> {remove:#x} LSDA {v.fde(remove)[1]:#x}', rows,
          f'+0x486 -> {DROP:#x}')
    ins = level.code(DROP)
    for k, text in [(9, 'cmp dword ptr [rdi], 2'), (12, f'je {DROP+0xd5:#x}'),
                    (0x15, 'mov rax, qword ptr [rdi + 0x50]'),
                    (0x1f, f'jno {DROP+0x5f:#x}'), (0x65, 'shl rax, 3'),
                    (0x69, 'lea rsi, [rax + rax*2]'), (0xa6, f'call {ITER:#x}'),
                    (0xb3, 'mov rsi, qword ptr [rbx + 0x30]'), (0xba, f'je {DROP+0xd5:#x}'),
                    (0xc0, 'shl rsi, 5'), (0xef, 'shl rsi, 5'), (0xfe, f'call {v.resume:#x}')]:
        v.expect(ins, k, text)
    check(v.pads(v.fde(DROP)[1]) == [(0xa0, 0xab, 0xdf, 0)], 'iterator cleanup')
    check(v.calls(ins) == {0x6f: FREE, 0xa6: ITER, 0xf5: FREE, 0xfe: v.resume}, 'calls')
    print('tag 2 -> return, tree sentinel 1<<63, ring strides 24 and 32, cleanup +0xdf')


def place(va, obj):
    raw = bytes.fromhex(obj['body'])
    body = bytearray(raw)
    links = []
    for field in obj['fields']:
        k, kind, add, name = (field[x] for x in ('offset', 'kind', 'addend', 'symbol'))
        check(raw[k:k+4] == bytes(4) and add == -4, 'RELA')
        if kind == 9:
            check(name == 'sdallocx' or name.endswith('13unwrap_failed'), 'GOT reference')
            dest = FREE if name == 'sdallocx' else FAIL
            slot, = [s for s, target in v.slots.items() if target == dest]
        elif kind == 4:
            check(va == DROP and raw[k-1] == 0xe8 and
                  ('10dying_next' in name or name == '_Unwind_Resume'), 'direct call')
            dest = slot = v.resume if name == '_Unwind_Resume' else ITER
        else:
            check(kind == 2 and va == ITER, 'location reference')
            slot = {0x38f: 0x642fba8, 0x39e: 0x642fc20}[k]
            dest = level.relative[slot]
            path = field['path'].encode()
            data = bytes.fromhex(field['data'])
            check(len(data) == 24 and level.word(data, 8) == len(path) and
                  v.data('.data.rel.ro', slot, 24) == data and
                  v.data('.rodata', dest, len(path)) == path, 'location')
        struct.pack_into('<i', body, k, slot + add - (va + k))
        links.append([k, slot, dest])
    check(len(links) == (5 if va == DROP else 8), 'relocation count')
    return bytes(body), links


def replay(obj, four):
    v.image = (ROOT / level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    v.windows = {w['start']: w for w in json.loads((ROOT/'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    with (ROOT / level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        level.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        for addr in (ITER, FREE, FAIL):
            v.registered(addr, 'foundation')
        route()
        helper = obj['iterator']
        check(helper['symbol'] == '.text.' + obj['fields'][1]['symbol'], 'iterator binding')
        check(obj['body'] == four['body'] and place(DROP, obj) == place(DROP, four), 'four units')
        a, b = [bytes.fromhex(o['frame']) for o in (obj, four)]
        check(level.word(a, 0) == level.word(b, 0)+4 and a[8:] == b[8:]+bytes(4)
              and obj['cie'] == four['cie'] and obj['lsda'] == four['lsda'], 'frame padding')
        print('eight units +4 trailing DW_CFA_nop bytes, four units exact CFI')
        records = []
        for va, source in [(ITER, helper), (DROP, four)]:
            body, links = place(va, source)
            captured = level.compare(va, body, [])
            level.unwind(va, source)
            diff = [i for i, (x, y) in enumerate(zip(bytes.fromhex(source['body']), captured)) if x != y]
            print(f'{va:#x}..{va+len(body):#x}', len(body), sha(body), 'zero differences')
            print('bindings', [[hex(x) for x in item] for item in links])
            print('unlinked differences', diff)
            records.append(dict(start=va, bindings=links, fde=v.index[va], lsda=v.fde(va)[1],
                                unlinked_differences=diff))
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            for k in [x[0] for x in links] + ([11, 0x18, 0x1f, 0x68, 0xba, 0xc3, 0xf2] if va == DROP else []):
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: level.compare(va, bad, []))
            v.reject('LSDA', lambda: level.unwind(va, dict(source, lsda='00'+source['lsda'][2:])))
            frame = bytearray.fromhex(source['frame'])
            frame[21] ^= 1
            v.reject('CFI', lambda: level.unwind(va, dict(source, frame=frame.hex())))
        wrong = bytearray(body)
        struct.pack_into('<i', wrong, 0xa7, 0x244a820 - DROP - 0xab)
        print('substitute outer iterator 0x244a820', end=' ')
        v.reject('text', lambda: level.compare(DROP, wrong, []))
    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in INPUTS}
    window = dict(id=PREFIX+'2ddd410', component='orderbook', dependency='rust-core',
                  target='node115', start=DROP, end=DROP+len(body),
                  label='Orderbook remove cleanup, drop_in_place<Option<Level>>',
                  target_body_sha256=sha(captured), source_kind='sysroot-crate rebuild',
                  boundary_basis='Complete #115 FDE, book removal landing pads, Rust 1.95.0 drop glue, CFI and LSDA',
                  source=dict(path=REL+'/bodies.bin', encoding='binary', offset=0, body_sha256=sha(body)),
                  evidence=REL+'/windows.json', relocations=None)
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs=inputs, flags=FLAGS,
                  eight_units=obj, four_units=four, records=records, windows=[window])
    return {'windows.json': (json.dumps(result, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': body}


def register():
    # The shared registrar requires an exact serialization round trip.
    # 3059dbfeea uses an indented index alongside compact shards.
    path = PACKETS / 'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, PREFIX
    compact = reg.dump
    if (ROOT / 'research/byte-windows.json').read_text().startswith('{\n  "'):
        def dump(doc, newline, asc):
            if 'evidence_sha256' in doc:
                return json.dumps(doc, indent=2, ensure_ascii=asc, sort_keys=True) + ('\n' if newline else '')
            return compact(doc, newline, asc)
        reg.dump = dump
    reg.main()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        obj, four = build(8), build(4)
        check(obj == build(8) and four == build(4), 'double builds')
        control = build(8, True)
        check(control['body'] != obj['body'], 'field order')
        print('double builds equal, ring-first control differs', len(control['body'])//2, 'bytes')
    else:
        saved = json.loads((HERE/'windows.json').read_bytes())
        obj, four = saved['eight_units'], saved['four_units']
    for name, data in replay(obj, four).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        register()
