"""RE-004 #3913. Node #115 FeeTracker user_states collection and its direct calls."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/fees-users-map'
seq = runpy.run_path(str(HERE.parent / 'RE-004-fees-users-seq/census.py'))
row, prior, lib, target = (seq[k] for k in ('row', 'prior', 'lib', 'target'))
old, fields, GOT = row['old'], seq['fields'], seq['GOT']
VA, N = 0x528ece0, 2463
WINDOW_PREFIX = 'node115-fees-users-map-'
LABELS = [VA]
EDGES = {
    'arr/ref': 0x57ceba0, 'arr/vec': 0x57cee80,
    'uint/ref': 0x57d00b0, 'uint/vec': 0x57cfd20,
    'key/ref': 0x531fe80, 'key/vec': 0x5320910,
    'tuple/ref': prior['BEND'], 'tuple/vec': prior['END'],
    'row/ref': 0x54990e0, 'row/vec': 0x5498990,
    'eq3': 0x4e07520, 'eq6': 0x4e086d0,
    'drop3': 0x4e522a0, 'drop6': 0x4e4dee0,
    'grow': prior['GROW'], 'reserve': prior['RES'], 'end': 0x5306e90,
    'location': 0x64a46c8, '_Unwind_Resume': prior['UNWIND'],
}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert (r['start'], r['end']) == (VA, VA+N) and r['result']['relocation_qualified']
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base + '/bodies.bin', base + '/census.json'
    w = dict(id=WINDOW_PREFIX + format(VA, 'x'), target='node115', component='fees',
             dependency='vendored-crates', label='rmp-serde FeeTracker user_states with inlined tuple headers',
             start=VA, end=VA+N, target_body_sha256=r['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0 with inline hint on UnknownLengthCompound::from',
             boundary_basis='Full #115 FDE, FeeTracker caller, post-ThinLTO collect_seq STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=N, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def outer(img, fs):
    parent, key, site = 0x56795d0, 0x56799b2, 0x56799dd
    assert target.callers(img, fs, VA) == [parent]
    ins = {i.address: i for i in prior['instructions'](img, fs, parent)}
    assert key + 7 + ins[key].disp == 0x9290e5 and img.read(0x9290e5, 11) == b'user_states'
    assert ins[key+7].op_str == 'edx, 0xb'
    for addr, dest in [(0x56799c1, 0x57cf860), (site, VA)]:
        assert ins[addr].mnemonic == 'call' and ins[addr].operands[0].imm == dest
    assert ins[0x56799d0].op_str == 'rdx, [r15 + 0xb0]'
    return dict(frame=fs.range_of(parent), key=key, site=site, setup=img.read(key, site+5-key).hex())


def placed(obj, va, rels, img, fs, dyn):
    elf, sym, section = obj
    frame = fs.range_of(va)
    src = section.data()
    assert frame['start'] == va and len(src) == frame['end'] - va
    dst = img.read(va, len(src))
    code = prior['instructions'](img, fs, va)
    ends = {i.address + i.size: i for i in code}
    for f in rels:
        end = va + f['offset'] + 4
        ins = ends[end]
        d = f['symbol_va']
        if f['kind'] == 4:
            assert ins.mnemonic in ('call', 'jmp') and ins.operands[0].imm == d
            assert d == prior['UNWIND'] or fs.range_of(d)['start'] == d
        else:
            assert 'rip' in ins.op_str and end + ins.disp == d
            if f['kind'] == 9:
                f['dynamic'] = dyn[d]
            else:
                assert f['kind'] == 2 and ins.mnemonic == 'lea'
    stats = lib['byte_progress'].compare(src, dst, rels)
    assert stats['relocation_qualified'] and lib['place'](va, src, rels) == dst
    return dict(start=va, end=frame['end'], frame=frame, symbol=sym.name, instructions=len(code),
                source_hex=src.hex(), target_hex=dst.hex(), **row['hashes'](src, dst),
                result=stats, relocations=rels)


def unwind(obj, frame, img, tools):
    elf, sym, _ = obj
    raw = prior['unwind'](elf, sym, frame, img, True)
    table = elf.get_section_by_name('.gcc_except_table.' + sym.name)
    assert elf.get_section_by_name('.rela' + table.name) is None
    syms = elf.get_section_by_name('.symtab')
    relocs = list(elf.get_section_by_name('.rela.eh_frame').iter_relocations())
    pc, = [r for r in relocs if syms.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx']]
    lsda, = [r for r in relocs if r['r_offset'] == pc['r_offset'] + 9]
    assert lsda['r_info_type'] == 2 and lsda['r_addend'] == 0
    assert elf.get_section(syms.get_symbol(lsda['r_info_sym'])['st_shndx']).name == table.name
    data = elf.get_section_by_name('.eh_frame').data()
    ptr = pc['r_offset']-4
    start = ptr - struct.unpack_from('<I', data, ptr)[0]
    cie = data[start:start+32]
    return old['unwind'](frame, bytes.fromhex(raw['object_fde']), cie, table.data(), tools)


def compare(run, img, fs, tools):
    dyn = tools[2]
    obj, defs = seq['objects'](WORK/run)
    rels, children = [], {}
    for f, section in fields(obj):
        name = f['symbol']
        if f['kind'] == 2:
            label = 'location'
            f['data'] = seq['location'](obj[0], section, img, dyn, EDGES[label])
        elif '11finish_grow' in name:
            label = 'grow'
        else:
            label = seq['role'](name)
        if f['kind'] == 9:
            d = GOT[label]
            assert dyn[d][:2] == (8, 0)
        else:
            d = EDGES[label]
            if f['kind'] == 4 and label != '_Unwind_Resume':
                assert children.setdefault(label, name) == name
        rels.append(dict(**f, label=label, symbol_va=d))
    assert len(rels) == 39 and {f['label'] for f in rels} == EDGES.keys() | GOT.keys()
    root = placed(obj, VA, rels, img, fs, dyn)
    root['source_offset'] = 0
    root['unwind'] = unwind(obj, root['frame'], img, tools)
    assert root['instructions'] == 477 and len(bytes.fromhex(root['unwind']['lsda'])) == 152
    samples = [helper(label, defs[name], img, fs, dyn) for label, name in children.items()]
    assert len(samples) == 17 and sum('result' in s for s in samples) == 10
    return root, samples


def helper(label, obj, img, fs, dyn):
    va = EDGES[label]
    frame = fs.range_of(va)
    body = obj[2].data()
    dst = img.read(va, frame['end']-va)
    item = dict(start=va, label=label, object_size=len(body), target_size=len(dst))
    if len(body) != len(dst):
        return dict(**item, symbol=obj[1].name, extent=frame, **row['hashes'](body, dst),
                    source_hex=body.hex(), target_hex=dst.hex())
    if label.startswith('row/'):
        refs = [dict(f, data_hex=s.data().hex() if f['kind'] == 2 else '') for f, s in fields(obj)]
        rels = old['bind'](refs, int(label == 'row/ref'), fs, img.read)
    else:
        free, reserve = prior['FREE'], prior['RES']
        destinations = {
            'grow': prior['CALLS'][prior['GROW']], 'reserve': prior['CALLS'][reserve],
            'arr/vec': [0x57d0b20, reserve, reserve, reserve],
            'key/vec': [0x57cee80, 0x57cfd20, free, row['HEX'], 0x57cf5d0],
            'key/ref': [0x57ceba0, 0x57d00b0, free, row['HEX'], 0x57cf860],
            'drop3': [0x5246190, free], 'drop6': [0x5247df0, free],
            'end': [0x57ceba0, free, prior['COPY'], free, prior['GROW'], reserve, free, prior['UNWIND']],
        }
        rels = [dict(f, symbol_va=d) for (f, _), d in zip(fields(obj), destinations[label], strict=True)]
    item.update(placed(obj, va, rels, img, fs, dyn))
    if label.startswith('row/'):
        item['unwind'] = prior['unwind'](*obj[:2], frame, img, True)
    return item


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = old['pretty'].image_tools(blob)
    old['references'](blob, tools, fs)
    root, helpers = compare('a', img, fs, tools)
    assert (root, helpers) == compare('b', img, fs, tools)
    root['caller'] = outer(img, fs)
    src, dst = bytes.fromhex(root['source_hex']), bytes.fromhex(root['target_hex'])
    rels = root['relocations']
    mask = {i for r in rels for i in range(r['offset'], r['offset']+4)}
    assert min(mask) >= 16 and len(mask) == 156
    copies = [v for v in fs.starts if img.read(v, 16) == src[:16] and fs.range_of(v)['end'] == v+N
              and all(i in mask or x == y for i, (x, y) in enumerate(zip(src, img.read(v, N))))]
    assert copies == [VA]
    assert all(img.read(VA+i, N) != dst for i in (-1, 1))
    for i, field in enumerate(rels):
        wrong = rels.copy()
        wrong[i] = dict(field, symbol_va=field['symbol_va']+1)
        assert lib['place'](VA, src, wrong) != dst
    linked = lib['place'](VA, src, rels)
    for bit in range(N*8):
        changed = bytearray(dst)
        changed[bit//8] ^= 1 << (bit % 8)
        assert changed != linked
    print(hex(VA), root['result']['raw_equal_bytes'], '/', N, 'raw,', len(rels),
          'placements,', N*8, 'single-bit changes rejected, unique equal shape')
    controls = {}
    for run, length in [('cold', 2492), ('plain', 2479)]:
        obj, _ = seq['objects'](WORK/run)
        bad = obj[2].data()
        assert len(bad) == length
        symbols = [f['symbol'] for f, _ in fields(obj)]
        assert ('_rjem_realloc' in symbols) == (run == 'cold')
        controls[run] = dict(symbol=obj[1].name, source_hex=bad.hex(), sha256=sha256(bad).hexdigest(),
                             relocations=[f for f, _ in fields(obj)])
        print(run, length, 'unequal extent')
    for h in helpers:
        print(hex(h['start']), h['label'], h['object_size'], h['target_size'],
              'placed' if 'result' in h else 'extent mismatch')
    doc = dict(target_sha256=target.SHA256, records=[root], helpers=helpers, controls=controls, copies=copies)
    for name, data in [('bodies.bin', src), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
