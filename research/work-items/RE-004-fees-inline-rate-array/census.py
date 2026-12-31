"""RE-004 #3913. Resolve the remaining FeeRateMapSerde writer shapes on node 115."""
import json
import re
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT/'research/work-items'
WORK = ROOT/'work/fees-array-jem'
WINDOW_PREFIX = 'node115-fees-inline-rate-array-'
REF, OWN = 0x419fe50, 0x41a6090
LABELS = {REF: 'borrowed Vec', OWN: 'owned Vec'}
LENGTH = {REF: 1314, OWN: 708}
PARENTS = {REF: [0x36a3bf0, 0x36a44d0, 0x3c1b380, 0x3c1dc70],
           OWN: [0x36a38a0, 0x3c1b670, 0x3c1d2e0]}
ERR, HEADER = 0x7c65f7, 0x3d50270
GROW, RES, TRY = 0x43bd550, 0x43bd910, 0x43bd640
MARK, OTHER, EXTEND = 0x3d4f5f0, 0x3d4f580, 0x3d984d0
END, OEND = 0x41d3f60, 0x41d4150
ENUM, FREE, MEM, UNWIND = 0x3d52310, 0x64df4a0, 0x64df508, 0x63f0a50
DEST = {
    REF: [HEADER, HEADER, ERR, GROW, RES, GROW, TRY, MARK, TRY, MARK, TRY, END, GROW]+[RES]*5,
    OWN: [EXTEND, OTHER, EXTEND, OEND, ERR]+[RES]*7,
    GROW: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
    RES: [0x64df498, GROW, 0x64df498], TRY: [GROW],
    MARK: [ENUM, GROW, RES], OTHER: [ENUM, RES], EXTEND: [MEM, RES],
    END: [0x41c5d30, HEADER, GROW, RES, FREE, MEM, FREE, FREE, UNWIND],
    OEND: [0x41c5b90, 0x3d50540, MEM, FREE, FREE, RES, FREE, UNWIND],
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i, (va, r) in enumerate(zip(LABELS, records, strict=True)):
        assert r['start'] == va and r['end'] == va + LENGTH[va] and r['result']['relocation_qualified']
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), target='node115', component='fees',
            dependency='vendored-crates', label='rmp-serde FeeRateMapSerde inline write_f64, ' + LABELS[va],
            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0',
            boundary_basis='Complete #115 FDE and post-ThinLTO serialize_newtype_struct STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTH[va],
                        body_sha256=r['source_body_sha256']),
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(copy, tools):
    base = WORK/copy
    src = (base/'rmp/src/encode/dec.rs').read_bytes()
    original = (ROOT/'src/node115-db/vendor/rmp-0.8.14/src/encode/dec.rs').read_bytes()
    assert src == (original if copy == 'control' else original.replace(
        b'pub fn write_f64', b'#[inline]\npub fn write_f64'))
    assert (base/'harness/src/main.rs').read_bytes() == (PACKETS/'RE-004-fees-rate-array-rmp/rates.rs').read_bytes()
    d = base/'out/release/deps'
    binary = d.parent/'reserve_accumulator_rmp'
    exe, = [p for p in d.glob(binary.name+'-*') if '.' not in p.name and p.samefile(binary)]
    functions = {}
    for path in sorted(d.glob(exe.name+'.reserve_accumulator_rmp.*.rcgu.o')):
        elf = tools['ELFFile'](path.open('rb'))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                assert s.name not in functions
                functions[s.name] = (elf, s, elf.get_section(s['st_shndx']))
    return functions


def compare(copy, img, fs, prior, tools):
    defs = objects(copy, tools)
    roles = dict(prior['LABELS'])
    roles.update({HEADER: 'write_array_len', 0x3d50540: 'write_array_len',
                  0x41c5d30: 'write_bin_len', 0x41c5b90: 'write_bin_len',
                  GROW: 'finish_grow', RES: 'do_reserve_and_handle', TRY: 'try_reserve',
                  MARK: 'write_marker', OTHER: 'write_marker', EXTEND: 'extend_from_slice',
                  END: 'SerializeTuple$GT$3end', OEND: 'SerializeTuple$GT$3end', ENUM: 'to_u8'})
    writers = {obj[1]['st_size']: name for name, obj in defs.items() if 'serialize_newtype_struct' in name}
    assert sorted(writers) == [708, 1314]
    names = {v: writers[n] for v,n in LENGTH.items()}
    rows, helpers = [], {}
    for va in [*DEST, HEADER]:
        elf, sym, sec = defs[names[va]]
        code = sec.data()
        frame = fs.range_of(va)
        assert frame['start'] == va
        dst = img.read(va, frame['end']-va)
        fields = list(tools['fields_of']((elf, sym, sec)))
        row = dict(start=va, end=frame['end'], frame=frame, symbol=sym.name, source_hex=code.hex(),
                   source_body_sha256=prior['sha'](code), target_body_sha256=prior['sha'](dst),
                   target_hex=dst.hex(), relocations=fields)
        if va == HEADER:
            assert len(code) == 735 and len(dst) == 713
            linked = (PACKETS/'RE-002-node115-rmp-encode-link/linked-code.bin').read_bytes()
            assert linked[16791:16791+713] == dst
            helpers[va] = row
            continue
        insns = prior['instructions'](img, fs, va)
        if va in LENGTH:
            assert len(code) == len(dst) == LENGTH[va]
            refs = [i for i in insns if i.mnemonic == 'call' or 'rip' in i.op_str]
            assert [i.address+i.size-va-4 for i in refs] == [f['offset'] for f in fields]
        for field, d in zip(fields, DEST[va], strict=True):
            o, name, kind = field['offset'], field['symbol'], field['kind']
            if d == ERR:
                assert kind == 2 and name.startswith('.rodata.') and code[o-3:o] == b'\x48\x8d\x05'
                assert img.read(d, 21) == tools['ERROR']
            else:
                assert roles[d] in name
                assert kind == (9 if d == MEM or d in prior['SLOTS'] else 4)
                if va in LENGTH:
                    assert code[o-1] == 0xe8
                if d in DEST or d == HEADER:
                    assert names.setdefault(d, name) == name
            field['symbol_va'] = d
        linked = tools['place'](va, code, fields)
        row['result'] = tools['byte_progress'].compare(code, dst, fields)
        assert row['result']['relocation_qualified'] and linked == dst
        row['unwind'] = prior['unwind'](elf, sym, frame, img, True)
        if va not in LENGTH:
            helpers[va] = row
            continue
        mask = {i for f in fields for i in range(f['offset'], f['offset']+4)}
        assert min(mask) >= 16
        shapes = [v for v in fs.starts if img.read(v,16) == code[:16]
                  and fs.range_of(v)['end'] == v+len(code)
                  and all(i in mask or x == y for i,(x,y) in enumerate(zip(code,img.read(v,len(code)))))]
        assert shapes == [va]
        for j, f in enumerate(fields):
            moved = fields[:]
            moved[j] = dict(f, symbol_va=f['symbol_va']+1)
            assert tools['place'](va, code, moved) != dst
        for i in range(len(dst)*8):
            changed = bytearray(dst)
            changed[i//8] ^= 1 << (i%8)
            assert linked != changed
        assert img.read(va-1,len(dst)) != linked != img.read(va+1,len(dst))
        rows.append(row)
    return rows, helpers


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    prior = runpy.run_path(str(PACKETS/'RE-004-fees-rate-tuple/census.py'))
    tools = runpy.run_path(str(PACKETS/'RE-004-fees-rate-array-rmp/census.py'))
    target = prior['target']
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    records, helpers = compare('a', img, fs, prior, tools)
    again, second_helpers = compare('b', img, fs, prior, tools)

    # The separate path dependencies change Rust disambiguators and CIE distances.
    # Keep both sets. Each build independently resolves the complete symbol names.
    def shape(key, value):
        if isinstance(value, dict):
            return {k: shape(k, v) for k, v in value.items()}
        if isinstance(value, list):
            return [shape(None, v) for v in value]
        if key == 'symbol':
            value = re.sub(r'17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$', '', value)
            return re.sub(r'(?<=Lanon\.)[0-9a-f]{32}', '', value)
        if key == 'object_fde':
            return value[:8]+value[16:]
        return value

    assert shape(None, records) == shape(None, again)
    assert shape(None, helpers) == shape(None, second_helpers)
    second = {r['start']: dict(symbol=r['symbol'], fields=[f['symbol'] for f in r['relocations']],
                               object_fde=r.get('unwind', {}).get('object_fde'))
              for r in [*again, *second_helpers.values()]}
    control = objects('control', tools)
    negative = {len(s.data()): dict(symbol=name, source_hex=s.data().hex())
                for name, (_, _, s) in control.items() if 'serialize_newtype_struct' in name}
    assert sorted(negative) == [384, 692]
    print('No inline hint, unmatched extents', sorted(negative))
    data = bytearray()
    for row in records:
        v = row['start']
        sites = []
        assert target.callers(img, fs, v) == PARENTS[v]
        for parent in PARENTS[v]:
            seq = prior['instructions'](img, fs, parent)
            for j, i in enumerate(seq):
                if i.mnemonic != 'call' or i.bytes[0] != 0xe8 or i.operands[0].imm != v:
                    continue
                pre = seq[j-5:j]
                lea = pre[0]
                assert lea.bytes[:3] == b'\x48\x8d\x15' and lea.address+7+lea.disp == 0x79d4bf
                assert pre[3].bytes == bytes.fromhex('b90f000000') and pre[2].op_str.startswith('r8, ')
                sites.append(dict(parent=fs.range_of(parent), site=i.address, source=pre[2].op_str,
                                  setup=img.read(lea.address, i.address+5-lea.address).hex()))
        assert img.read(0x79d4bf,15) == b'FeeRateMapSerde'
        assert len(sites) == (5 if v == REF else 4)
        row.update(xrefs=sites, source_offset=len(data))
        data.extend(bytes.fromhex(row['source_hex']))
        print(hex(v), row['result']['raw_equal_bytes'], '/', LENGTH[v], 'raw,',
              len(row['relocations']), 'fields,', len(sites), 'sites,', LENGTH[v]*8, 'bits rejected')
    for addr, row in helpers.items():
        print(hex(addr), 'helper source/target', len(row['source_hex'])//2, len(row['target_hex'])//2,
              'placed' if 'unwind' in row else 'extent mismatch, independent linked body checked')
    print('Two builds agree. Selected bytes', len(data))
    doc = dict(target_sha256=target.SHA256, records=records, helpers=helpers, control=negative, second_build=second)
    for name, body in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(body)
        assert (HERE/name).read_bytes() == body


if __name__ == '__main__':
    main()
