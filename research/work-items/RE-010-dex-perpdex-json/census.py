"""Static comparison of the #115 PerpDex JSON reader and its sequence caller."""
import importlib.util
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
P = Path('research/work-items').resolve()
sys.path.insert(0, str(P / 'RE-010-dex-cap-tree'))
from tree import bp, read, digest, require, unwind, eh_frame_records

fields = runpy.run_path(str(P / 'RE-010-dex-hip3-visitor/census.py'))['fields']
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DROP = 0x3f26290
STRUCT, OUTER, VISIT = 0x4042ae0, 0x3fc7310, 0x38b0f10
# Observed ELF destinations in ascending object relocation order, including
# the middle visitor already registered by the residual-perp-json packet.
SITES = {
    DROP: [0x64df4a0, 0x3d90a50, 0x3f38b20, 0x64df4a0, 0x3d90a50, 0x64df4a0,
           0x63f0a50, 0x64df4c0],
    0x4042ae0: [
        0x3ef1a90, 0x7c02c8, 0x3f479f0, 0x64e08f8, 0x452380, 0x4515c0, 0x3ef1b00,
        0x4055440, 0x3c92480, 0x40d5a00, 0x64df508, 0x3f81d30, 0x3f4cb30, 0x3ef1a90,
        0x458f990, 0x64df4a0, 0x3f81d30, 0x3ef3560, 0x64df508, 0x3f38b20, 0x3f4cb30,
        0x7c32ca, 0x46dd7f0, 0x4325c4, 0x46f32c0, 0x40d5a00, 0x64df508, 0x3f4cb30,
        0x7c32cf, 0x46dd7f0, 0x4325c4, 0x46f32c0, 0x647d190, 0x647b348, 0x45a8f80,
        0x3d964d0, 0x64df4a0, 0x7c32de, 0x46dd7f0, 0x4325c4, 0x46f32c0, 0x3f3b6f0,
        0x3da3ab0, 0x64df4a0, 0x647d190, 0x647b348, 0x45a8f80, 0x392e140, 0x3f1edc0,
        0x3f3b6f0, 0x3d964d0, 0x64df4a0, 0x3ef34a0, 0x64df508, 0x64df4a0, 0x3f3e000,
        0x64df508, 0x3f38b20, 0x64df4a0, 0x64df508, 0x64df508, 0x4055440, 0x3f4cb30,
        0x3f1edc0, 0x647d190, 0x647b348, 0x45a8f80, 0x3f3b6f0, 0x3ef1a90, 0x3ef1a90,
        0x3ef1a90, 0x3ef1a90, 0x3c92480, 0x3ef1a90, 0x64df508, 0x64805c0, 0x3ef2ab0,
        0x4671240, 0x7c32ca, 0x46dd7f0, 0x43351a, 0x46f32c0, 0x7c32de, 0x46dd7f0,
        0x43351a, 0x46f32c0, 0x7c32ea, 0x46dd7f0, 0x43351a, 0x46f32c0, 0x7c32cf,
        0x46dd7f0, 0x43351a, 0x46f32c0, 0x3ef1a90, 0x3ef1a90, 0x3ef1a90, 0x3ef1a90,
        0x647dd08, 0x64df520, 0x647f5e8, 0x64df848, 0x647f5d0, 0x64df848, 0x647f5d0,
        0x64df520, 0x647f5e8, 0x64df520, 0x647dd08, 0x64df520, 0x3f1edc0, 0x3f3b6f0,
        0x3f3b6f0, 0x64df4a0, 0x3f44ce0, 0x64df4a0, 0x3f44ce0, 0x64df4c0, 0x3f1ecc0,
        0x3f1ecc0, 0x3f1ecc0, 0x3f1ecc0, 0x64df4c0, 0x3d964d0, 0x64df4c0, 0x3f1cd20,
        0x3f1edc0, 0x3f3b6f0, 0x3f44ce0, 0x64df4c0, 0x3d964d0, 0x64df4a0, 0x63f0a50,
        0x64df4c0,
    ],
    0x3fc7310: [
        0x3ef1a90, 0x38b0f10, 0x3ef3560, 0x64df4a0, 0x3d90a50, 0x64df4a0, 0x3f38b20,
        0x64df4a0, 0x4671240, 0x647e5b8, 0x3ef2ab0, 0x647dd08, 0x64df520, 0x647de00,
        0x64df848, 0x647de00, 0x64df520, 0x64df4a0, 0x63f0a50, 0x3f26290, 0x3f26290,
        0x64df4c0, 0x3d90a50, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0,
    ],
    0x38b0f10: [
        0x64df508, 0x3f4cb30, 0x7c89bb, 0x6483dc8, 0x4042ae0, 0x64e60c8, 0x3d90a50,
        0x64df4a0, 0x38f9d40, 0x64df4c0, 0x3d90a50, 0x64df4a0, 0x63f0a50, 0x64df4c0,
        0x38fd4e0, 0x63f0a50, 0x64df4c0,
    ],
}
SLOTS = {
    0x64df4a0: (0x635de30, 'sdallocx'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
    0x64df520: (0x1681da0, 'panic_const_add_overflow'),
    0x64df848: (0x1681e40, 'panic_const_sub_overflow'),
    0x64e08f8: (0x5c56b60, 'parse_str'),
    0x64e60c8: (0x43bc6e0, 'grow_one'),
}


def load(folder):
    defs, local = {}, {}
    for path in sorted(folder.glob('*alt_state_decode-*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym.name and isinstance(sym['st_shndx'], int):
                item = obj, obj.get_section(sym['st_shndx']), sym
                local[obj, sym.name] = item
                if sym['st_info']['bind'] != 'STB_LOCAL':
                    defs[sym.name] = item
    return local, defs


def collect(folder):
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'node #115')
    print('node #115', SHA)
    elf = ELFFile(io.BytesIO(raw))
    frames = {r['start']: r for r in eh_frame_records(raw)[1]}
    dyn = elf.get_section_by_name('.rela.dyn')
    relative = {o: a for o, k, a in struct.iter_unpack('<QQq', dyn.data()) if k == 8}
    dynsym = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dynsym.get_symbol(r['r_info_sym']).name
               for table in (dyn, elf.get_section_by_name('.rela.plt'))
               for r in table.iter_relocations() if r['r_info_type'] in (6, 7)}
    plt = read(elf, 0x63f0a50, 6, '.plt')
    require(plt[:2] == b'\xff\x25' and
            imports[0x63f0a56 + struct.unpack_from('<i', plt, 2)[0]] == '_Unwind_Resume', 'PLT')
    require(imports[0x64df508] == 'memcpy', 'copy slot')
    local, defs = load(folder)

    def resolve(obj, key):
        name = key.removeprefix('.text.')
        return local.get((obj, name), defs.get(name))

    def target(a):
        return read(elf, a, frames[a]['end'] - a, '.text')

    helpers, data, roots = {}, {}, {}
    for a, token in ((STRUCT, 'deserialize_struct'), (OUTER, 'deserialize_seq'), (VISIT, 'visit_seq')):
        roots[a], = [v for (_, n), v in local.items()
                     if token in n and 'PerpDex' in n and 'StrRead' in n and v[2]['st_size'] > 500]

    outer, section, _ = roots[OUTER]
    drop1, drop2 = [resolve(outer, r['symbol']) for r, _ in fields(outer, section)
                    if r['offset'] in (601, 616)]
    require(drop1 == drop2 and all(k in drop1[2].name for k in
            ('drop_in_place', 'Result', 'Vec', 'PerpDex', 'serde_json')), 'result cleanup')
    roots[DROP] = drop1

    def helper(a, obj, key):
        item = resolve(obj, key)
        if a in roots:
            require(item == roots[a], 'linked visitor')
            return
        require(a in frames, ('callee', hex(a)))
        rec = dict(symbol=key, frame=frames[a], target_sha256=digest(target(a)))
        if item:
            o, s, sy = item
            b = s.data()
            require(sy['st_size'] == len(b) and sy['st_value'] == 0, 'helper range')
            rec.update(size=len(b), source_sha256=digest(b))
            if len(b) == len(target(a)):
                rel = [r for r, _ in fields(o, s)]
                cmp = bp.compare(b, target(a), rel)
                rec.update(comparison=cmp, relocations=rel)
        if rec not in helpers.setdefault(a, []):
            helpers[a].append(rec)

    def constant(a, obj, r, sec, parent):
        item = resolve(obj, r['symbol'])
        if item:
            obj, sec, _ = item
        require(sec is not None, ('missing constant', hex(a)))
        b = sec.data()
        off = item[2]['st_value'] if item else r['symbol_offset']
        links = list(fields(obj, sec))
        if a == 0x7c02c8:
            require(len(b) == 56 and len(links) == 14 and parent == STRUCT, 'switch extent')
            labels = []
            for j, (row, dest) in enumerate(links):
                require(row['offset'] == 4*j and row['kind'] == 2 and
                        dest.name == roots[STRUCT][1].name, 'switch edge')
                label = row['addend'] - 4*j
                require(0 <= label < len(target(STRUCT)), 'switch range')
                labels.append(label)
            table = struct.pack('<14i', *(STRUCT + x - a for x in labels))
            require(table == read(elf, a, len(table), '.rodata'), 'switch')
            return dict(labels=labels, placed_hex=table.hex())
        if sec.name.startswith('.rodata'):
            if sec.name == '.rodata.cst16':
                payload = b[off:off+16]
            elif sec.name == '.rodata.str1.1':
                payload = b[off:b.index(0, off)+1]
            else:
                payload = b[off:]
            require(payload and not links and payload == read(elf, a, len(payload), '.rodata'),
                    ('literal', hex(a), payload))
            return dict(bytes_hex=payload.hex())
        require(b == read(elf, a, len(b), '.data.rel.ro') and off == 0, ('descriptor', hex(a)))
        pointers = {}
        for row, dest in links:
            i = row['offset']
            va = relative[a+i]
            require(row['kind'] == 1, 'absolute data reference')
            if va in frames:
                require(len(b) == 32 and i == 24 and row['addend'] == 0, 'vtable')
                helper(va, obj, row['symbol'])
                pointers[i] = dict(method=va, symbol=row['symbol'])
                if va in (0x4228f70, 0x38db620):
                    method_obj, method, _ = resolve(obj, row['symbol'])
                    (ref, literal), = fields(method_obj, method)
                    expect, address = {
                        0x4228f70: (b'struct PerpDex', 0x7c83b1),
                        0x38db620: (b'a sequence', 0x7a03c9),
                    }[va]
                    require(ref['offset'] == 14 and ref['kind'] == 2 and ref['addend'] == -4
                            and literal.data() == expect == read(elf, address, len(expect), '.rodata')
                            and va + 18 + struct.unpack_from('<i', target(va), 14)[0] == address
                            and helpers[va][0]['comparison']['relocation_qualified'], 'Expected fmt')
                    pointers[i].update(description=expect.decode(), address=address)
            else:
                n, = struct.unpack_from('<Q', b, i+8)
                start = row['addend'] + row['symbol_offset']
                payload = dest.data()[start:start+n]
                require(len(payload) == n and payload == read(elf, va, n, '.rodata'),
                        ('pointer', hex(a), payload))
                pointers[i] = dict(address=va, string=payload.decode())
        require(len(pointers) == (4 if a == 0x6483dc8 else 1), 'data links')
        return dict(bytes_hex=b.hex(), pointers=pointers)

    pool, records = bytearray(), {}
    for a, (obj, sec, sym) in roots.items():
        src, tgt = sec.data(), target(a)
        require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                sym['st_size'] == len(src) == len(tgt), 'whole function')
        rows = list(fields(obj, sec))
        rel = [r for r, _ in rows]
        cmp = bp.compare(src, tgt, rel)
        require(cmp['relocation_qualified'] and not cmp['raw_equal'], ('fixed bytes', hex(a)))
        require(not bp.compare(bytes([src[0]^1]) + src[1:], tgt, rel)['relocation_qualified'], 'entry')
        placed = bytearray(src)
        for j, ((r, sec_ref), dest) in enumerate(zip(rows, SITES[a], strict=True)):
            i, k, key = r['offset'], r['kind'], r['symbol']
            require(r['addend'] == -4 and src[i:i+4] == bytes(4), 'displacement')
            require(not bp.compare(src, tgt, rel[:j]+rel[j+1:])['relocation_qualified'], 'omission')
            struct.pack_into('<i', placed, i, dest-a-i-4)
            if k == 9:
                if dest == 0x64df508:
                    require(key == 'memcpy', 'memcpy')
                else:
                    addr, token = SLOTS[dest]
                    require(relative[dest] == addr and token in key, 'slot')
                    helper(addr, obj, key)
            elif k == 4 and dest == 0x63f0a50:
                require(key == '_Unwind_Resume', 'resume')
            elif dest in frames:
                require(k in (2, 4), 'function relocation')
                helper(dest, obj, key)
            else:
                require(k == 2, 'data relocation')
                value = constant(dest, obj, r, sec_ref, a)
                require(data.setdefault(dest, value) == value, 'shared constant')
        require(placed == tgt, 'placement')
        for r in rel:
            bad = placed.copy()
            bad[r['offset']] ^= 1
            require(bp.compare(src, bad, rel)['relocation_qualified'] and bad != tgt, 'masked mutation')
        labels = {
            STRUCT: 'PerpDex JSON deserialize_struct over StrRead',
            OUTER: 'serde_json deserialize_seq for Vec<PerpDex> over StrRead',
            DROP: 'drop_in_place<Result<Vec<PerpDex>, serde_json::Error>>',
            VISIT: 'VecVisitor<PerpDex> JSON visit_seq over StrRead',
        }
        rec = dict(start=a, end=frames[a]['end'], frame=frames[a],
                   symbol=labels[a], linkage=sym.name, body_sha256=digest(src), target_body_sha256=digest(tgt),
                   comparison=cmp, relocations=rel, destinations=SITES[a],
                   unwind=unwind(elf, frames[a], sym.name, obj, sec))
        records[a] = rec
        if a != VISIT:
            rec.update(component='foundation' if a == DROP else 'dex-registry',
                       dependency={STRUCT: None, OUTER: 'vendored-crates', DROP: 'rust-core'}[a],
                       offset=len(pool))
            pool += src
        print(hex(a), len(src), 'raw', cmp['raw_equal_bytes'], 'fixed', cmp['non_relocation_bytes'],
              'fields', len(rel), 'CFI, LSDA, entry, omission and field controls passed')
    names = [v['string'] for v in data[0x6483dc8]['pointers'].values()]
    require(names == ['books', 'funding_tracker', 'twap_tracker', 'perp_to_annotation'], 'field order')
    require(data[0x647d190]['pointers'][0]['string'] == 'struct PerpDex with 4 elements', 'arity')
    print('field table', names, 'constants', len(data))
    gaps = []
    for a, group in sorted(helpers.items()):
        for row in group:
            if not row.get('comparison', {}).get('relocation_qualified'):
                gaps.append(hex(a))
                print('helper gap', hex(a), row.get('size'), 'vs', len(target(a)))
    print('distinct helper targets', len(helpers), 'unqualified edges by symbol and target', len(gaps))
    doc = dict(target_sha256=SHA, windows=[records[STRUCT], records[OUTER], records[DROP]],
               prior_visitor=records[VISIT], data=data, helpers=helpers, slots=SLOTS)
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    return bytes(pool), re.sub(r'\.llvm\.\d+', '.llvm', text) + '\n'


def controls(dirs):
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'node #115')
    frames = {r['start']: r for r in eh_frame_records(raw)[1]}
    for mode, path, expected in zip(('baseline', 'wrapper'), dirs, (8583, 8647), strict=True):
        local, _ = load(Path(path) / 'first')
        (obj, sec, sym), = [v for (_, n), v in local.items()
                            if 'deserialize_struct' in n and 'PerpDex' in n and 'StrRead' in n]
        require(sym['st_size'] == sec.data_size == expected != frames[STRUCT]['end'] - STRUCT,
                'extent control')
        deps = [r for r, _ in fields(obj, sec)]
        print(SHA, mode, hex(STRUCT), sec.data_size, digest(sec.data()), len(deps), 'fields')


def register():
    spec = importlib.util.spec_from_file_location('state', P / 'RE-008-alt-state-decoders/census.py')
    state = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(state)
    state.HERE = HERE
    state.register()


if __name__ == '__main__':
    if sys.argv[1:2] == ['--controls']:
        controls(sys.argv[2:])
    elif sys.argv[1:] == ['--register']:
        register()
    else:
        body, report = collect(Path(sys.argv[1]) / 'first')
        if sys.argv[2:] == ['--write']:
            (HERE / 'bodies.bin').write_bytes(body)
            (HERE / 'census.json').write_text(report, encoding="utf-8")
        else:
            require(not sys.argv[2:] and body == (HERE / 'bodies.bin').read_bytes() and
                    report == (HERE / 'census.json').read_text(encoding="utf-8"), 'stale packet')
