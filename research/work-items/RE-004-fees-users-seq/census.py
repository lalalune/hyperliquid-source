"""RE-004 #3913. The two user_states sequence roots in node #115."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/fees-users-seq'
row = runpy.run_path(str(HERE.parent / 'RE-004-fees-row-hex/verify_rows.py'))
lib, prior, target = (row[k] for k in ('lib', 'prior', 'target'))
WINDOW_PREFIX = 'node115-fees-users-seq-'
VA, OTHER, N = 0x220fe90, 0x4196d10, 2324
LABELS = [VA]
SOURCE = b'/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/encode.rs'
# Names classify post-LTO symbols. Order is the same in both complete FDEs.
EDGES = {
    'arr/ref': (0x25e7940, 0x3d50270),
    'arr/vec': (0x25e7c10, 0x3d50540),
    'key/ref': (0x2297f40, 0x41cf6c0),
    'key/vec': (0x22962a0, 0x41ce910),
    'uint/ref': (0x25e9c70, 0x3d517e0),
    'uint/vec': (0x25e9f10, 0x3d51450),
    'tuple/ref': (0x22997f0, 0x41d3f60),
    'tuple/vec': (0x22999e0, 0x41d4150),
    'row/ref': (0x28b6ee0, 0x3c1bd60),
    'row/vec': (0x28b6790, 0x3c1c2d0),
    'eq3': (0x2e39a10, 0x3d241f0),
    'eq6': (0x2e3ba60, 0x3d24540),
    'drop3': (0x26b6c70, 0x4536880),
    'drop6': (0x26a89b0, 0x452c310),
    'reserve': (0x231e050, 0x43bd910),
    'end': (0x227e2e0, 0x41acea0),
    'location': (0x642c1e0, 0x6481ff8),
    '_Unwind_Resume': (0x63f0a50,) * 2,
}
GOT = {'_rjem_malloc': 0x64df480, '_rjem_sdallocx': 0x64df4a0,
       'panic_const_add_overflow': 0x64df520, 'handle_error': 0x64df498,
       'panic_in_cleanup': 0x64df4c0}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r['start'] == VA and r['end'] == VA + N and r['result']['relocation_qualified']
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base + '/bodies.bin', base + '/census.json'
    w = dict(id=WINDOW_PREFIX + format(VA, 'x'), target='node115', component='fees',
             dependency='vendored-crates', label='rmp-serde user_states IndexMap sequence writer',
             start=VA, end=VA+N, target_body_sha256=r['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0 with inline hint on UnknownLengthCompound::from',
             boundary_basis='Full #115 FDE, user_states caller, post-ThinLTO collect_seq STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=N, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    defs = {}
    for path in sorted((WORK / run).glob('user.user.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                assert sym.name not in defs
                defs[sym.name] = elf, sym, elf.get_section(sym['st_shndx'])
    obj, = [o for k, o in defs.items() if all(x in k for x in
            ('14FallibleWriter', '11collect_seq', '8IndexMap', '6FeeRow'))]
    return obj, defs


def role(name):
    for k in [*GOT, '_Unwind_Resume']:
        if k in name:
            return k
    for stem, key in [('write_array_len', 'arr'), ('write_uint', 'uint'),
                      ('SerializeTuple3end', 'tuple'), ('serialize_element', 'key'),
                      ('6FeeRow', 'row')]:
        if stem in name:
            assert ('14FallibleWriter' in name) != ('3Vech' in name)
            if key == 'key':
                assert '4User' in name
            return key + ('/ref' if '14FallibleWriter' in name else '/vec')
    if 'SerializeSeq3end' in name:
        return 'end'
    if 'do_reserve_and_handle' in name:
        return 'reserve'
    assert '5L1Map' in name
    size, = [n for n in '36' if 'Ayj' + n + '_' in name]
    assert ('PartialEq' in name) != ('drop_in_place' in name)
    return ('eq' if 'PartialEq' in name else 'drop') + size


def location(elf, sec, img, dyn, dest):
    data = sec.data()
    assert sec.name.startswith('.data.rel.ro.') and len(data) == 24
    assert data == img.read(dest, 24) == struct.pack('<QQII', 0, len(SOURCE), 525, 17)
    rel, = elf.get_section_by_name('.rela' + sec.name).iter_relocations()
    assert (rel['r_info_type'], rel['r_offset']) == (1, 0)
    ref = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
    off = ref['st_value'] + rel['r_addend']
    assert dyn[dest] == (8, 0, 4451454)
    path = elf.get_section(ref['st_shndx']).data()[off:off+len(SOURCE)]
    assert path == SOURCE == img.read(dyn[dest][2], len(SOURCE))
    return dict(raw=data.hex(), path=path.decode(), path_offset=off, relative=dyn[dest])


def fields(obj):
    elf, sym, sec = obj
    assert sym['st_value'] == 0 and sym['st_size'] == len(sec.data())
    table = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
        ref = table.get_symbol(r['r_info_sym'])
        o, k = r['r_offset'], r['r_info_type']
        assert r['r_addend'] == -4 and sec.data()[o:o+4] == bytes(4)
        section = elf.get_section(ref['st_shndx']) if isinstance(ref['st_shndx'], int) else None
        name = ref.name
        if not name:
            assert ref['st_info']['type'] == 'STT_SECTION'
            name = section.name.removeprefix('.text.')
        yield dict(offset=o, kind=k, width=4, symbol=name, addend=-4), section


def compare(run, img, fs, dyn):
    obj, defs = objects(run)
    elf, sym, sec = obj
    src = sec.data()
    assert len(src) == N
    records = []
    for group, (outer, key, offset, site, v, own, ref) in enumerate(row['PATHS']):
        assert v == (VA, OTHER)[group]
        caller = {i.address: i for i in prior['instructions'](img, fs, outer)}
        assert img.read(key+7+caller[key].disp, 11) == b'user_states'
        assert caller[key+30].op_str == f'rdx, [r15 + {hex(offset)}]'
        assert caller[site].mnemonic == 'call' and caller[site].operands[0].imm == v
        frame = fs.range_of(v)
        assert (frame['start'], frame['end']) == (v, v+N)
        dst = img.read(v, N)
        seq = prior['instructions'](img, fs, v)
        refs = [i for i in seq if i.mnemonic == 'call' or 'rip' in i.op_str]
        rels = []
        for (r, section), ins in zip(fields(obj), refs, strict=True):
            k, name = r['kind'], r['symbol']
            assert v + r['offset'] + 4 == ins.address + ins.size
            label = 'location' if k == 2 else role(name)
            if k == 9:
                d = GOT[label]
                assert dyn[d][:2] == (8, 0)
                r['dynamic'] = dyn[d]
            else:
                d = EDGES[label][group]
            if k == 2:
                assert ins.mnemonic == 'lea'
                r['data'] = location(elf, section, img, dyn, d)
            else:
                assert ins.mnemonic == 'call'
            if k == 4:
                assert ins.bytes[0] == 0xe8 and ins.operands[0].imm == d
                if label != '_Unwind_Resume':
                    hf = fs.range_of(d)
                    assert hf['start'] == d
                    helper = defs[name]
                    if section is not None:
                        assert helper[2].name == section.name
                    r.update(object_size=helper[1]['st_size'], target_size=hf['end']-d)
            else:
                assert k in (2, 9) and 'rip' in ins.op_str and ins.address+ins.size+ins.disp == d
            rels.append(dict(**r, symbol_va=d, label=label))
        assert len(rels) == 38 and {r['label'] for r in rels} == EDGES.keys() | GOT.keys()
        stats = lib['byte_progress'].compare(src, dst, rels)
        assert stats['relocation_qualified'] and lib['place'](v, src, rels) == dst
        records.append(dict(start=v, end=v+N, source_offset=0, frame=frame, symbol=sym.name, instructions=len(seq),
                            outer=outer, site=site, setup=img.read(key, site+5-key).hex(),
                            source_hex=src.hex(), target_hex=dst.hex(), **row['hashes'](src, dst),
                            result=stats, relocations=rels, unwind=prior['unwind'](elf, sym, frame, img, True)))
    return records


def helpers(records, run, img, fs, dyn):
    _, defs = objects(run)
    seen = set()
    output = []
    for group, rec in enumerate(records):
        marker = (0x25eab50, 0x3d52310)[group]
        grow = (0x231dc90, 0x43bd550)[group]
        reserve = EDGES['reserve'][group]
        arr = EDGES['arr/ref'][group]
        free = GOT['_rjem_sdallocx']
        fail = GOT['handle_error']
        edges = {
            'arr/ref': [marker] + [grow]*3 + [reserve]*3,
            'arr/vec': [marker] + [reserve]*3,
            'end': [arr, free, 0x64df508, free, grow, reserve, free, 0x63f0a50],
            'reserve': [fail, grow, fail],
            'drop3': [0x2474d20, free],
            'drop6': [0x2470760, free],
        }
        for i, mode in enumerate(('vec', 'ref')):
            edges['key/'+mode] = [EDGES['arr/'+mode][group], EDGES['uint/'+mode][group],
                                  free, row['HEX'], row['EDGES']['write_str'][2*group+i]]
        for r in rec['relocations']:
            v, label = r['symbol_va'], r['label']
            if 'object_size' not in r or v in seen:
                continue
            seen.add(v)
            helper = defs[r['symbol']]
            body = helper[2].data()
            dst = img.read(v, r['target_size'])
            item = dict(label=label, start=v, object_size=len(body), target_size=len(dst),
                        **row['hashes'](body, dst))
            output.append(item)
            if len(body) != len(dst):
                continue
            seq = prior['instructions'](img, fs, v)
            if label.startswith('row/'):
                ix = 2*group + int(label == 'row/ref')
                rels = row['bind'](helper, defs, ix, seq, img, fs)
                row['branches'](v, seq, lib['place'](v, body, rels), ix)
            else:
                rels = []
                ends = {i.address + i.size: i for i in seq}
                for (f, _), d in zip(fields(helper), edges[label], strict=True):
                    ins = ends[v + f["offset"] + 4]
                    if f['kind'] == 9:
                        assert ins.address+ins.size+ins.disp == d
                        f['dynamic'] = dyn[d]
                    else:
                        assert f['kind'] == 4 and ins.operands[0].imm == d
                        assert d == 0x63f0a50 or fs.range_of(d)['start'] == d
                    rels.append(dict(**f, symbol_va=d))
            placed = lib['place'](v, body, rels)
            diff = [i for i, (x, y) in enumerate(zip(placed, dst)) if x != y]
            assert len(diff) == (2+2*group if label.startswith('row/') else 0)
            item.update(source_hex=body.hex(), target_hex=dst.hex(), mismatches=diff,
                        relocations=rels, frame=fs.range_of(v))
    assert len(seen) == 32
    return output


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    dyn = row['old']['pretty'].image_tools(blob)[2]
    records = compare('a', img, fs, dyn)
    assert records == compare('b', img, fs, dyn)
    support = helpers(records, 'a', img, fs, dyn)
    assert support == helpers(records, 'b', img, fs, dyn)
    plain, _ = objects('plain')
    bad = plain[2].data()
    assert len(bad) == 2294 and bad[0x5f:0x65].hex() == '450fb77c2408'
    print('without inline hint', len(bad), 'bytes, unequal extent')
    for r in records:
        v = r['start']
        dst = bytes.fromhex(r['target_hex'])
        src = bytes.fromhex(r['source_hex'])
        rels = r['relocations']
        assert target.callers(img, fs, v) == [r['outer']]
        assert r['instructions'] == 457 and len(bytes.fromhex(r['unwind']['table'])) == 156
        assert all(img.read(v+i, N) != dst for i in (-1, 1))
        linked = lib['place'](v, src, rels)
        for i, f in enumerate(rels):
            altered = rels.copy()
            altered[i] = dict(f, symbol_va=f['symbol_va']+1)
            assert lib['place'](v, src, altered) != dst
        for bit in range(8*N):
            changed = bytearray(dst)
            changed[bit//8] ^= 1 << (bit % 8)
            assert linked != changed
        print(hex(v), r['result']['raw_equal_bytes'], '/', N, 'raw,', len(rels),
              'fields,', 8*N, 'bits rejected', 'selected' if v == VA else 'excluded twin')
    mask = {j for f in rels for j in range(f['offset'], f['offset']+4)}
    twins = [v for v in fs.starts if img.read(v, 16) == src[:16] and fs.range_of(v)['end'] == v+N
             and all(i in mask or x == y for i, (x, y) in enumerate(zip(src, img.read(v, N))))]
    assert twins == [VA, OTHER]
    assert records[0]["source_hex"] == records[1]["source_hex"]
    for h in support:
        print(hex(h['start']), h['label'], h['object_size'], h['target_size'],
              'extent mismatch' if 'mismatches' not in h else 'residuals '+str(h['mismatches']))
    doc = dict(target_sha256=target.SHA256, records=records[:1], excluded=records[1],
               helpers=support, shapes=twins, control=dict(source_hex=bad.hex(), sha256=sha256(bad).hexdigest()))
    for name, data in [('bodies.bin', src), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
