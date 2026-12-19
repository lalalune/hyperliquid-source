"""Resolve edges paired by the MainOrHip3 diagnostic, without crediting its three readers."""
from collections import Counter
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent/'RE-010-dex-hip3-dispatch'
flow = runpy.run_path(str(PRIOR/'replay.py'))
from tree import ELFFile, bp, digest, eh_frame_records, read, require, unwind

fields = flow['HIGH']['fields']
SHA = flow['HIGH']['SHA']
GAPS = {0x6355830, 0x635de30, 0x1865570, 0x22a3a80, 0x4d42b50, 0x1d75420, 0x5c56b60}


def replay(build):
    old = json.loads((PRIOR/'flow.json').read_text())['records']
    fresh = json.loads(flow['collect'](build))['records']
    # The shorter remapped decode.rs shifts two strings in .rodata.str1.1.
    for a, rec in fresh.items():
        for p, q in zip(rec['field_pairs'], old[a]['field_pairs'], strict=True):
            if p != q:
                require(a != str(flow['JSON']) and p['target_base'] in (0x4325c4, 0x43351a)
                        and p['symbol_offset'] + 18 == q['symbol_offset'], 'format offset')
                require(dict(p, symbol_offset=q['symbol_offset']) == q, 'changed field')
        require(dict(rec, field_pairs=old[a]['field_pairs']) == old[a], 'changed reader')
    return fresh


def collect(build):
    roots = replay(build)
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'node #115')
    elf = ELFFile(io.BytesIO(raw))
    frames = {r['start']: r for r in eh_frame_records(raw)[1]}
    dyn = elf.get_section_by_name('.rela.dyn')
    relative = {o: a for o, k, a in struct.iter_unpack('<QQq', dyn.data()) if k == 8}
    symbols = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: symbols.get_symbol(r['r_info_sym']).name
               for table in (dyn, elf.get_section_by_name('.rela.plt'))
               for r in table.iter_relocations() if r['r_info_type'] in (6, 7)}
    plt = read(elf, 0x63f0a50, 6, '.plt')
    require(plt[:2] == b'\xff\x25' and imports[0x63f0a56 + struct.unpack_from('<i', plt, 2)[0]]
            == '_Unwind_Resume' and imports[0x64df508] == 'memcpy', 'imports')
    defs, local = {}, {}
    for path in sorted((build/'release/deps').glob('alt_state_decode_bin-*.rcgu.o.rcgu.o')):
        o = ELFFile(io.BytesIO(path.read_bytes()))
        for s in o.get_section_by_name('.symtab').iter_symbols():
            if s.name and isinstance(s['st_shndx'], int):
                item = o, o.get_section(s['st_shndx']), s
                local[o, s.name] = item
                if s['st_info']['bind'] != 'STB_LOCAL':
                    defs[s.name] = item

    def resolve(o, name):
        key = name.removeprefix('.text.unlikely.').removeprefix('.text.')
        return local.get((o, key), defs.get(key))

    def constant(o, r, section):
        item = resolve(o, r['symbol'])
        if item:
            o, section, sym = item
            return o, section, sym['st_value']
        require(section is not None, 'constant section')
        return o, section, r['symbol_offset']

    helpers, data, edges, slots = {}, {}, {}, {}

    def helper(addr, o, name):
        frame = frames[addr]
        target = read(elf, addr, frame['end']-addr, '.text')
        rec = dict(frame=frame, target_sha256=digest(target), symbol=name)
        item = resolve(o, name)
        if item:
            obj, sec, sym = item
            src = sec.data()
            require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == len(src)
                    and sym['st_value'] == 0, 'symbol extent')
            rec.update(size=len(src), source_sha256=digest(src))
            if len(src) == len(target):
                rel = [r for r, _ in fields(obj, sec)]
                cmp = bp.compare(src, target, rel)
                require(cmp['relocation_qualified'], ('helper', hex(addr)))
                masked = {i for row in rel for i in range(row['offset']-(3 if row['kind'] == 22 else 0),
                                                           row['offset']+4)}
                pos = next(i for i in range(len(src)) if i not in masked)
                bad = bytearray(src)
                bad[pos] ^= 1
                require(not bp.compare(bytes(bad), target, rel)['relocation_qualified'], 'fixed byte')
                for r in rel:
                    if r['kind'] == 22:
                        i = r['offset']
                        require('RandomState' in r['symbol'] and 'KEYS' in r['symbol'] and
                                struct.unpack_from('<i', target, i)[0] == -1104, 'TLS')
                rec.update(comparison=cmp, relocations=rel, unwind=unwind(elf, frame, sym.name, obj, sec))
        else:
            require(name in ('_rjem_malloc', '_rjem_sdallocx'), ('unresolved', name))
        require(('comparison' in rec) == (addr not in GAPS), ('gap', hex(addr)))
        require(helpers.setdefault(addr, rec) == rec, ('inconsistent helper', hex(addr)))

    def check_data(addr, o, r, section):
        o, s, off = constant(o, r, section)
        buf = s.data()
        if s.name.startswith('.rodata'):
            if s.name == '.rodata.cst16':
                b = buf[off:off+16]
            elif s.name == '.rodata.str1.1':
                b = buf[off:buf.index(0, off)+1]
            else:
                b = buf[off:]
            require(b and b == read(elf, addr, len(b), '.rodata'), ('literal', hex(addr)))
            return dict(literal=b.hex())
        require(off == 0 and buf == read(elf, addr, len(buf), '.data.rel.ro'), ('data', hex(addr)))
        (ref, part), = fields(o, s)
        i = ref['offset']
        dest = relative[addr+i]
        require(ref['kind'] == 1 and buf[i:i+8] == bytes(8), 'absolute pointer')
        result = dict(raw=buf.hex(), pointer=i, destination=dest)
        if dest in frames:
            require((len(buf), i) in ((32, 24), (8, 0)) and ref['addend'] == 0, 'method')
            helper(dest, o, ref['symbol'])
            result.update(method=ref['symbol'])
        else:
            require(i == 0 and len(buf) in (16, 24, 32), 'descriptor')
            _, part, offset = constant(o, ref, part)
            start = offset + ref['addend']
            n = 16 if len(buf) == 32 else struct.unpack_from('<Q', buf, 8)[0]
            payload = part.data()[start:start+n]
            require(n and payload == read(elf, dest, n, '.rodata'), ('pointer', hex(addr)))
            result.update(payload=payload.hex())
        return result

    for key, rec in roots.items():
        a = int(key)
        obj, sec, _ = defs[rec['symbol']]
        tab = {r['offset']: (r, s) for r, s in fields(obj, sec)}
        seen = set()
        rows = []
        for p in rec['field_pairs']:
            i, j, base = p['offset'], p['target_offset'], p['target_base']
            q, t = tab.pop(i)
            k = q['kind']
            require(j not in seen and 0 <= j <= sec.data_size-4, 'paired field')
            seen.add(j)
            disp = struct.pack('<i', base+q['addend']-a-j)
            require(read(elf, a+j, 4, '.text') == disp, 'displacement')
            dest = base
            if base == rec['table_base']:
                require(k == 2 and t.name.startswith('.rodata._'), 'switch')
                label = 'switch'
            elif base in (0x63f0a50, 0x64df508):
                require((k, q['symbol']) == ((4, '_Unwind_Resume') if base == 0x63f0a50 else (9, 'memcpy')),
                        'import')
                label = 'import'
            elif k == 9 or base in frames:
                if k == 9:
                    dest = relative[base]
                    slots[base] = dest
                helper(dest, obj, q['symbol'])
                label = 'gap' if dest in GAPS else 'qualified'
            else:
                require(k == 2 and q['addend'] in (-4, 12), 'constant')
                value = check_data(base, obj, q, t)
                require(data.setdefault(base, value) == value, 'shared data')
                label = 'data'
            rows.append([i, j, base, dest, label])
        require(not tab and len(rows) == 175, 'complete fields')
        print(hex(a), dict(sorted(Counter(row[-1] for row in rows).items())))
        edges[a] = rows

    # The object adds a forwarding symbol between each parent and the
    # Option reader. Preserve that mismatch before checking the next edge.
    options = {}
    for addr, descriptor, inner in [(0x22a3a80, 0x641ccb0, 0x193bac0),
                                    (0x4d42b50, 0x6497718, 0x49545d0)]:
        o, thunk, _ = defs[helpers[addr]['symbol']]
        (jmp, _), = fields(o, thunk)
        require(thunk.data() == b'\xe9'+bytes(4) and (jmp['kind'], jmp['offset'], jmp['addend'])
                == (4, 1, -4) and 'deserialize_option' in jmp['symbol'], 'forwarder')
        owner, sec, sym = resolve(o, jmp['symbol'])
        require(sym['st_size'] == sec.data_size == frames[addr]['end']-addr == 241 and
                sym['st_value'] == 0 and sym['st_info']['type'] == 'STT_FUNC', 'option extent')
        t = read(elf, addr, 241, '.text')
        rel = [r for r, _ in fields(owner, sec)]
        cmp = bp.compare(sec.data(), t, rel)
        require(cmp['relocation_qualified'] and [(r['kind'], r['offset'], r['addend']) for r in rel]
                == [(2, 83, -4), (4, 158, -4)], 'option fields')
        require(bytes.fromhex(data[descriptor]['payload']) == b'failed to fill whole buffer'
                and helpers[inner]['size'] == 5519 and 'Hip3StarState' in rel[1]['symbol'], 'inner')
        require(resolve(owner, rel[1]['symbol'])[2].name == helpers[inner]['symbol'].removeprefix('.text.'),
                'common inner reader')
        def place(dst):
            code = bytearray(sec.data())
            struct.pack_into('<i', code, 83, descriptor-addr-87)
            struct.pack_into('<i', code, 158, dst-addr-162)
            return code
        swapped = place(0x49545d0 if inner == 0x193bac0 else 0x193bac0)
        require(place(inner) == t and swapped != t and
                bp.compare(sec.data(), swapped, rel)['relocation_qualified'], 'swapped option reader')
        options[addr] = dict(thunk=thunk.data().hex(), jump=jmp, source_sha256=digest(sec.data()),
                             descriptor=descriptor, inner=inner, relocations=rel, comparison=cmp,
                             unwind=unwind(elf, frames[addr], sym.name, owner, sec))
        print('after forwarder', hex(addr), cmp['raw_equal_bytes'], '/ 241', hex(descriptor), hex(inner))
    # Both MessagePack copies call these GOT slots. The any_num visitors
    # are different monomorphizations, even with the same input reader.
    for slot, target, suffix in [(0x64e4b48, 0x3405df0, '9___Visitor'),
                                 (0x64e4b50, 0x344d750, '14___FieldVisitor')]:
        name = helpers[target]['symbol']
        require(slots[slot] == target and 'any_num' in name and 'visit_enums_'+suffix in name,
                'numeric visitor')
    require(helpers[0x3405df0]['size'] == 711 and helpers[0x344d750]['size'] == 705, 'visitor swap')
    require(len(helpers) == 109 and len(data) == 48 and len(slots) == 10, 'distinct bindings')

    good = [v for v in helpers.values() if 'comparison' in v]
    require(helpers.keys() >= GAPS, 'missing negatives')
    print('unique helper targets', len(helpers), 'qualified', len(good),
          'raw', sum(v['comparison']['raw_equal_bytes'] for v in good),
          'of', sum(v['size'] for v in good), 'constants', len(data), 'GOT slots', len(slots))
    for addr in sorted(GAPS):
        r = helpers[addr]
        print('gap', hex(addr), r.get('size'), 'vs', r['frame']['end']-addr)
    direct = set(helpers)
    nested = {}
    # Verify the two complete marker tables and the JSON Expected text.
    for addr, expected in {
        0x3405df0: [0x7761e8, 0x43fefd0, 0x4411ad0, 0x440c320, 0x4424530, 0x4420f00, 0x4421220,
                    0x43f9d10, 0x64622f0, 0x43f6f00, 0x43f6f00, 0x43de6b0, 0x43e4d50, 0x44000a0,
                    0x4409600, 0x43f9d10],
        0x344d750: [0x783368, 0x43ff400, 0x44006c0, 0x43f7110, 0x440c3b0, 0x4408f60, 0x64622f0,
                    0x43dcad0, 0x43e2f10, 0x43f7110, 0x4413020],
        0x2c7d0b0: [0x7d1cf9],
    }.items():
        o, sec, sy = defs[helpers[addr]['symbol']]
        placed = bytearray(sec.data())
        detail = dict(destinations=expected)
        for (r, part), dst in zip(fields(o, sec), expected, strict=True):
            require(r['addend'] == -4, 'nested addend')
            i = r['offset']
            struct.pack_into('<i', placed, i, dst-addr-i-4)
            if dst in frames:
                require(r['kind'] == 4 and 'visit_' in r['symbol'], 'numeric call')
                helper(dst, o, r['symbol'])
            elif dst in (0x7761e8, 0x783368):
                require(r['kind'] == 2 and part.data_size == 132 and
                        sec.data()[1:15] == bytes.fromhex('440fb6c2418d8040ffffff83f820'), 'marker range')
                labels = []
                starts = flow['decode'](sec.data())
                for link, code in fields(o, part):
                    pos = link['offset']
                    label = link['addend'] - pos
                    require(link['kind'] == 2 and pos == 4*len(labels) and code.name == sec.name
                            and label in starts, 'marker boundary')
                    labels.append(label)
                actual = read(elf, dst, 132, '.rodata')
                encoded = struct.pack('<33i', *(addr+j-dst for j in labels))
                require(encoded == actual and encoded[4:8]+encoded[:4]+encoded[8:] != actual, 'marker swap')
                detail.update(labels=labels, table_hex=actual.hex())
            else:
                require(r['kind'] == 2, 'nested PC32')
                detail['constant'] = check_data(dst, o, r, part)
                if dst == 0x64622f0:
                    require(bytes.fromhex(detail['constant']['payload']) == b'failed to fill whole buffer',
                            'numeric short read')
                else:
                    require(bytes.fromhex(detail['constant']['literal']) == b'struct variant MainOrHip3::Hip3',
                            'variant name')
        require(placed == read(elf, addr, len(placed), '.text'), 'nested placements')
        nested[addr] = detail
    deeper = {a: helpers.pop(a) for a in set(helpers)-direct}
    require(len(deeper) == 20, 'numeric callees')
    print('numeric helpers', len(deeper), 'raw',
          sum(v['comparison']['raw_equal_bytes'] for v in deeper.values()), 'of',
          sum(v['size'] for v in deeper.values()), '66 marker entries and Expected text passed')
    doc = dict(target_sha256=SHA, numeric=deeper, nested=nested, edges=edges, options=options, helpers=helpers, data=data, slots=slots)
    return re.sub(r'\.llvm\.\d+', '.llvm', json.dumps(doc, sort_keys=True, separators=(',', ':'))) + '\n'


if __name__ == '__main__':
    report = collect(Path('work')/sys.argv[1]/'build')
    dest = HERE/'bindings.json'
    if sys.argv[2:] == ['--write']:
        dest.write_text(report)
    else:
        require(not sys.argv[2:] and report == dest.read_text(), 'stale bindings')
