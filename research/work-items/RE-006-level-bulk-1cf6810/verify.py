"""MIT. RE-006. Static ThinLTO bulk_push comparison for node #115."""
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
REL = 'research/work-items/RE-006-level-bulk-1cf6810'
PREFIX = 'node115-re006-level-bulk-'
# Promotion, sorted-input caller, bulk_push, DedupSortedIter destructor.
PATHS = [(0x23aee20, 0x23b8000, 0x1d33ec0, 0x1c5b080),
         (0x23b41d0, 0x23b1c90, 0x1cf6810, 0x1c5b620),
         (0x5153d20, 0x5162470, 0x4ccc300, 0x4c30780),
         (0x515c470, 0x5166bc0, 0x4cf8060, 0x4c30ba0)]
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
        allocator, main, roots, mymap = [p.read_text(encoding="utf-8") for p in INPUTS]
        first = '    pub ring: VecDeque<RingEntry>,\n'
        second = '    pub priorities: L1Map<PriorityKey, usize>,\n'
        check(roots.count(first + second) == 1, 'field order')
        if not reverse:
            roots = roots.replace(first + second, second + first)
        main = (allocator.split('#[allow(dead_code)]')[0] + main.split('#[global_allocator]')[0]
                + '#[unsafe(no_mangle)] pub fn retain()' + main.split('fn main()')[1])
        for name, source in [('main', main), ('roots', roots), ('mymap', mymap)]:
            (out / (name + '.rs')).write_text(source, encoding="utf-8")
        flags = FLAGS + [f'-Ccodegen-units={units}']
        subprocess.run(flags + ['--crate-type=rlib', '--crate-name=foundation_map_replay', 'roots.rs'],
                       check=True, cwd=out)
        subprocess.run(flags + ['--crate-type=staticlib', '-Csave-temps', '-Clto=thin', '--extern',
                                'foundation_map_replay=libfoundation_map_replay.rlib', 'main.rs'],
                       check=True, cwd=out)
        hits = []
        for path in out.glob('main.foundation_map_replay*.o'):
            with path.open('rb') as f:
                elf = v.ELFFile(f)
                for idx, sec in enumerate(elf.iter_sections()):
                    if sec.name.startswith('.text.') and '9bulk_push' in sec.name and (sec.data_size > 2000 or reverse):
                        hits.append(extract(elf, idx, sec) if units in (8, 3) and not reverse
                                    else dict(body=sec.data().hex()))
        if reverse:
            check(sorted(len(x['body'])//2 for x in hits) == [1738, 1991], 'ring-first extents')
            return max(hits, key=lambda x: len(x['body']))
        obj, = hits
        if units in (8, 3):
            obj['helpers'] = helper_objects(out, obj)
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
                check((ref['r_offset'], ref['r_info_type'], ref['r_addend'], sym['st_value']) ==
                      (0, 1, 0, 0), 'path relocation')
                item['path'] = elf.get_section(sym['st_shndx']).data()[:level.word(data.data(), 8)].decode()
        fields.append(item)
    return dict(symbol=sec.name, body=sec.data().hex(), fields=fields,
                cie=level.record(frames, cie).hex(), frame=level.record(frames, off - 8).hex(),
                lsda=elf.get_section(exc).data().hex())


def helper_objects(out, obj):
    # Only the compiler symbols referenced from the rebuilt bulk function.
    names = {f['symbol'].removeprefix('.text.') for f in obj['fields']
             if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume'}
    found = {}
    for p in sorted(out.glob('main.foundation_map_replay*.o')):
        with p.open('rb') as stream:
            elf = v.ELFFile(stream)
            for sec in elf.iter_sections():
                if not sec.name.startswith('.text.') or sec.name[6:] not in names:
                    continue
                name = sec.name[6:]
                check(name not in found, 'duplicate helper')
                refs = elf.get_section_by_name('.rela' + sec.name)
                syms = elf.get_section(refs['sh_link'])
                fields = []
                for r in refs.iter_relocations():
                    sym = syms.get_symbol(r['r_info_sym'])
                    label = sym.name or elf.get_section(sym['st_shndx']).name
                    fields.append([r['r_offset'], r['r_info_type'], r['r_addend'], label])
                found[name] = dict(body=sec.data().hex(), fields=fields)
    check(len(names) == 5 and set(found) == names, 'helper closure')
    return found


def helper_checks(obj, records, units):
    results = {}
    for rec in records:
        by_name = {}
        for f, (k, slot, _) in zip(obj['fields'], rec['bindings'], strict=True):
            if f['kind'] != 4:
                continue
            name = f['symbol'].removeprefix('.text.')
            check(k == f['offset'] and by_name.setdefault(name, slot) == slot, 'shared direct binding')
        for name, helper in obj['helpers'].items():
            va = by_name[name]
            if va in results:
                continue
            raw = bytes.fromhex(helper['body'])
            check(len(raw) == v.fde(va)[0], 'helper extent')
            target = v.data('.text', va, len(raw))
            mask, dests = set(), []
            for k, kind, add, label in helper['fields']:
                check(kind in (2, 4, 9) and add == -4 and raw[k:k+4] == bytes(4), 'helper RELA')
                dest = va + k - add + struct.unpack_from('<i', target, k)[0]
                if label in by_name:
                    check(by_name[label] == dest, 'helper edge')
                dests.append(dest)
                mask.update(range(k, k+4))
            diffs = [k for k, (x, y) in enumerate(zip(raw, target)) if x != y and k not in mask]
            different = 0x59ce610 if units == 8 else 0x28230c0
            check(diffs == (list(range(41, 48)) if va == different else []), 'helper differences')
            results[va] = dict(start=va, symbol=name, sha256=sha(target), destinations=dests,
                               non_relocation_differences=diffs)
            print(units, 'units direct helper', hex(va), len(raw), 'fields', len(dests), 'other differences', diffs)
    check(len(results) == 12, 'distinct helpers')
    v.expect(level.code(0x59ce610), 0x29, 'add rdi, 8')
    v.expect(level.code(0x28230c0), 0x29, 'inc r12')
    return list(results.values())


def imported_copy():
    syms = v.section('.dynsym')
    slot, = [a for a, info, add in struct.iter_unpack('<QQq', v.section('.rela.dyn').data())
             if info & 0xffffffff == 6 and not add and syms.get_symbol(info >> 32).name == 'memcpy']
    return slot


def bind(va, destructor, obj):
    high = va >= 0x4000000
    direct = {'10dying_next': (0x2447830, 0x51da3a0), '86_$LT$alloc..vec..into_iter': (0x28230c0, 0x59ce610),
              '15bulk_steal_left': (0x1cbda10, 0x4c8ea00),
              '49drop_in_place': (0x1c543b0, 0x4c29d30),
              '208drop_in_place': (destructor, destructor), '_Unwind_Resume': (v.resume, v.resume)}
    got = {'malloc': 0x6355830, 'sdallocx': 0x635de30, '5panic': 0x1680e60,
           '18handle_alloc_error': 0x141e251, '13unwrap_failed': 0x1680c10, '16panic_in_cleanup': 0x1680cab}
    base = 0x649a468 if high else 0x641fa70
    locations = {0x975: 0x913338 if high else 0x5cd6a8, 0x97c: base,
                 0x9b2: 0x4585c0, 0x9b9: base+0x78, 0x9df: base+0x90}
    raw = bytes.fromhex(obj['body'])
    body, links = bytearray(raw), []
    for field in obj['fields']:
        k, kind, add, name = (field[x] for x in ('offset', 'kind', 'addend', 'symbol'))
        check(raw[k:k+4] == bytes(4) and add == -4, 'RELA field')
        dest = None
        if kind == 9:
            check(raw[k-2:k] == b'\xff\x15', 'GOTPCREL')
            if name == 'memcpy':
                slot = imported_copy()
            else:
                dest, = [a for suffix, a in got.items() if name.endswith(suffix)]
                slot, = [s for s, target in v.slots.items() if target == dest]
        elif kind == 2:
            slot = locations[k]
            data = bytes.fromhex(field['data'])
            if 'path' in field:
                path = field['path'].encode()
                check(len(data) == 24 and v.data('.data.rel.ro', slot, 24) == data, 'location')
                check(len(path) == level.word(data, 8) and
                      v.data('.rodata', level.relative[slot], len(path)) == path, 'path')
            else:
                check(v.data('.rodata', slot, len(data)) == data, 'message')
        else:
            check(kind == 4 and raw[k-1] == 0xe8, 'PLT32')
            dest, = [pair[high] for key, pair in direct.items() if key in name]
            slot = dest
        if dest not in (v.resume, None):
            v.registered(dest, 'foundation')
        struct.pack_into('<i', body, k, slot + add - (va + k))
        links.append([k, slot, dest])
    check(len(links) == 28, 'link count')
    return bytes(body), links


def replay(obj, alt):
    v.image = (ROOT / level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    catalogue = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_bytes())
    v.windows = {w['start']: w for w in catalogue['windows']}
    raw = bytes.fromhex(obj['body'])
    check(len(raw) == 2677 and '9bulk_push' in obj['symbol'], 'bulk extent')
    print('unlinked', len(raw), sha(raw))
    records, windows, blob = [], [], bytearray()
    with (ROOT / level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        level.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}

        for i, (caller, sorted_caller, va, destructor) in enumerate(PATHS):
            if i < 2:
                level.route(level.PATHS[i])
                check(level.PATHS[i][4] == caller, 'entry link')
            else:
                entry = (0x4dc42f0, 0x4dc52b0)[i-2]
                v.expect(level.code(entry), 0x196, f'call {caller:#x}')
            v.registered(caller, 'orderbook')
            v.registered(sorted_caller, 'foundation')
            v.expect(level.code(caller), 0xec, f'call {va:#x}')
            v.expect(level.code(sorted_caller), 0xd6, f'call {va:#x}')
            body, links = bind(va, destructor, obj)
            captured = level.compare(va, body, [])
            level.unwind(va, obj)
            print(f'{caller:#x}+0xec and {sorted_caller:#x}+0xd6 -> {va:#x}..{va+len(body):#x}',
                  sha(body), 'zero differences')
            print('bindings', [[hex(k), hex(s), hex(d) if d else None] for k, s, d in links])
            ins = level.code(va)
            for k, text in [(0x135, 'cmp r14, 3'), (0x146, 'lea rcx, [r12 + 0x88]'),
                            (0x25b, 'cmp r14, 2'), (0x265, 'cmp qword ptr [rsp + 8], rax'),
                            (0x26a, f'jne {va+0x380:#x}'), (0x334, 'shl rbp, 5'),
                            (0x436, 'cmp rax, 0xb'), (0x43a, f'jae {va+0x510:#x}'),
                            (0x56b, 'mov edi, 0x648'), (0x5ce, 'mov edi, 0x5e8')]:
                v.expect(ins, k, text)
            cap = ins[0x436].operands[1].imm
            leaf = ins[0x5ce].operands[1].imm
            inner = ins[0x56b].operands[1].imm
            check(leaf == 16 + 136 * cap and inner == leaf + (cap+1)*8, 'allocation sizes')
            print('room at 10,11,12', [n < cap for n in (10, 11, 12)], 'leaf', leaf, 'internal', inner)
            diff = [i for i, (x, y) in enumerate(zip(raw, captured)) if x != y]
            print('unlinked differences', diff)
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            for k in [0x138, 0x149, 0x26b, 0x337, 0x439, 0x56c, 0x5cf] + [x[0] for x in links]:
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: level.compare(va, bad, []))
            v.reject('LSDA', lambda: level.unwind(va, dict(obj, lsda='00' + obj['lsda'][2:])))
            frame = bytearray.fromhex(obj['frame'])
            frame[21] ^= 1
            v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=frame.hex())))
            twin = PATHS[i ^ 1][3]
            wrong, _ = bind(va, twin, obj)
            check(body != wrong and
                  body[:0xa61] == wrong[:0xa61] and body[0xa65:] == wrong[0xa65:], 'twin edge')
            print('swap dedup cleanup', hex(destructor), 'for', hex(twin), end=' ')
            v.reject('text', lambda: level.compare(va, wrong, []))
            records.append(dict(start=va, caller=caller, sorted_caller=sorted_caller, bindings=links,
                                fde=v.index[va], lsda=v.fde(va)[1], unlinked_differences=diff))
            windows.append(dict(id=PREFIX+f'{va:x}', component='orderbook', dependency='rust-alloc',
                                target='node115', start=va, end=va+len(body),
                                label=f'Orderbook level promotion bulk_push ({va:#x})',
                                target_body_sha256=sha(captured), source_kind='sysroot-crate rebuild',
                                boundary_basis='Complete #115 FDE, Rust 1.95.0 bulk_push, two callers, CFI and LSDA',
                                source=dict(path=REL+'/bodies.bin', encoding='binary',
                                            offset=len(blob), body_sha256=sha(body)),
                                evidence=REL+'/windows.json', relocations=None))
            blob.extend(body)
        check(alt['body'] == obj['body'], 'same unlinked text')
        for rec, (_, _, va, destructor) in zip(records, PATHS, strict=True):
            placed, links = bind(va, destructor, alt)
            check(rec['bindings'] == links, 'alternate bindings')
            level.compare(va, placed, [])
            level.unwind(va, alt)
        helpers = helper_checks(obj, records, 8)
        alternate = helper_checks(alt, records, 3)
        for k, reason in [(0x975, 'message'), (0x97c, 'location'), (0x9df, 'path')]:
            fields = [f.copy() for f in obj['fields']]
            item, = [f for f in fields if f['offset'] == k]
            if reason == 'path':
                item['path'] = '!' + item['path'][1:]
            else:
                data = bytearray.fromhex(item['data'])
                data[-1] ^= 1
                item['data'] = data.hex()
            v.reject(reason, lambda: bind(va, destructor, dict(obj, fields=fields)))

    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in INPUTS}
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs=inputs, flags=FLAGS,
                  units=8, object=obj, helpers=helpers, records=records, windows=windows,
                  three_units=dict(object=alt, helpers=alternate))
    return {'windows.json': (json.dumps(result, indent=2)+'\n').encode(), 'bodies.bin': blob}


def register():
    # The shared registrar requires an exact serialization round trip.
    # 3059dbfeea uses an indented index alongside compact shards.
    path = PACKETS / 'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, PREFIX
    compact = reg.dump
    if (ROOT / 'research/byte-windows.json').read_text(encoding="utf-8").startswith('{\n  "'):
        def dump(doc, newline, asc):
            if 'evidence_sha256' in doc:
                return json.dumps(doc, indent=2, ensure_ascii=asc) + ('\n' if newline else '')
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
        obj = build(8)
        check(obj == build(8), 'double build')
        alt = build(3)
        check(alt == build(3), 'three-unit double build')
        print('eight-unit and three-unit double builds equal')
        for units, reverse in [(16, False), (8, True)]:
            bad = build(units, reverse)
            check(bad['body'] != obj['body'], 'codegen control')
            print('control units', units, 'ring first', reverse, len(bad['body'])//2, 'bytes, different')
    else:
        saved = json.loads((HERE/'windows.json').read_bytes())
        obj = saved['object']
        alt = saved['three_units']['object']
    for name, data in replay(obj, alt).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        register()
