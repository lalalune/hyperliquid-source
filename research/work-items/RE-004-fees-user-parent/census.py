"""RE-004 #3913. DayParent with two direct serialize_f64 calls, node #115."""
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT/'research/work-items'
WORK = ROOT/'work/fees-parent-inline/day'
WINDOW_PREFIX = 'node115-fees-user-parent-'
V, N = 0x3c1dc70, 734
LABELS = {V: 'MessagePack fee state r/b/t/s with direct f64 writers'}
M, A, S, F, NEW, DAY = 0x3d4f6d0, 0x3d50270, 0x41c6110, 0x4199450, 0x419fe50, 0x3c1b380
KEYS = {0x7b9b44: b'r', 0x7b9b3b: b'b', 0x7b9b60: b't', 0x7b9b41: b's', 0x79d4bf: b'FeeRateMapSerde'}
DEST = [M, A, 0x7b9b44, S, 0x79d4bf, NEW, 0x7b9b3b, S, F, 0x7b9b60, S, DAY, 0x7b9b41, S, F]
MARK, GROW, RES, MEM = 0x3d52310, 0x43bd550, 0x43bd910, 0x64df508
ROLES = {M: 'write_map_len', A: 'write_array_len', S: 'write_str', F: 'serialize_f64',
         NEW: 'serialize_newtype_struct', DAY: 'DayRates', MARK: 'Marker5to_u8',
         GROW: 'finish_grow', RES: 'do_reserve_and_handle', MEM: 'memcpy'}
HEADER = [MARK]+[GROW]*3+[RES]*3
CALLEES = {M: HEADER, A: HEADER, F: [GROW, RES]*2,
           S: [GROW, MARK, GROW, GROW, GROW, MEM, GROW, GROW]+[RES]*6}


def build_delta(records, bodies_sha, census_sha):
    row, = records
    assert row['start'] == V and row['end'] == V+N and row['result']['relocation_qualified']
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base+'/bodies.bin', base+'/census.json'
    w = dict(id=WINDOW_PREFIX+format(V, 'x'), label=LABELS[V], target='node115', component='fees',
             start=V, end=V+N, target_body_sha256=row['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Complete x86-64 FDE and DayParent STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=N, body_sha256=row['source_body_sha256']),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(copy, lib):
    directory = WORK/copy/'release/deps'
    exe, = [x for x in directory.glob('token_info_bin-*') if '.' not in x.name
            and x.samefile(directory.parent/'token_info_bin')]
    results = {}
    for path in sorted(directory.glob(exe.name+'.token_info-*.rcgu.o')):
        elf = lib['ELFFile'](path.open('rb'))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                assert sym.name not in results
                results[sym.name] = elf, sym, elf.get_section(sym['st_shndx'])
    return results


def fields(obj):
    elf, sym, sec = obj
    assert sym['st_value'] == 0 and sym['st_size'] == len(sec.data())
    table = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        ref = table.get_symbol(r['r_info_sym'])
        off, k = r['r_offset'], r['r_info_type']
        assert r['r_addend'] == -4 and sec.data()[off:off+4] == bytes(4)
        field = dict(offset=off, kind=k, width=4, symbol=ref.name, addend=-4)
        if k == 2:
            data = elf.get_section(ref['st_shndx'])
            assert ref['st_value'] == 0 and data.name.startswith('.rodata')
            field['symbol'] = ref.name or data.name
            field['literal'] = data.data().decode('ascii')
        yield field


def extract(copy, lib, prior, img, fs):
    defs = objects(copy, lib)
    obj, = [o for name, o in defs.items() if 'DayParent' in name and o[1]['st_size'] == (736 if copy == 'control' else N)]
    code = obj[2].data()
    rels = list(fields(obj))
    if copy == 'control':
        assert [(f['offset'], f['kind']) for f in rels if 'serialize_f64' in f['symbol']] == [(463, 9), (613, 9)]
        return dict(source_hex=code.hex(), symbol=obj[1].name, fields=rels)
    frame = fs.range_of(V)
    assert frame['start'] == V and frame['end'] == V+N
    dst = img.read(V, N)
    seq = prior['instructions'](img, fs, V)
    refs = [i for i in seq if i.mnemonic == 'call' or 'rip' in i.op_str]
    helpers = {}
    for f, insn, d in zip(rels, refs, DEST, strict=True):
        assert V+f['offset']+4 == insn.address+insn.size
        f['symbol_va'] = d
        if d in KEYS:
            assert f['kind'] == 2 and insn.mnemonic == 'lea' and insn.address+insn.size+insn.disp == d
            assert f['literal'].encode() == KEYS[d] == img.read(d, len(KEYS[d]))
            continue
        name = f['symbol']
        assert f['kind'] == 4 and ROLES[d] in name
        assert insn.bytes[0] == 0xe8 and insn.operands[0].imm == d
        if d in helpers:
            assert helpers[d]['symbol'] == name
            continue
        h = defs[name]
        hf = fs.range_of(d)
        assert hf['start'] == d
        raw, target = h[2].data(), img.read(d, hf['end']-d)
        record = dict(frame=hf, symbol=name, source_hex=raw.hex(), target_hex=target.hex())
        if d in CALLEES:
            sub = list(fields(h))
            for entry, addr in zip(sub, CALLEES[d], strict=True):
                assert ROLES[addr] in entry['symbol'] and entry['kind'] == (9 if addr == MEM else 4)
                entry['symbol_va'] = addr
            assert lib['place'](d, raw, sub) == target, hex(d)
            record.update(fields=sub, unwind=prior['unwind'](h[0], h[1], hf, img, True))
        else:
            assert (d, len(raw), len(target)) in [(NEW, 769, 1314), (DAY, 749, 750)]
        helpers[d] = record
    placed = lib['place'](V, code, rels)
    stats = lib['byte_progress'].compare(code, dst, rels)
    assert stats['relocation_qualified'] and placed == dst
    row = dict(start=V, end=V+N, frame=frame, symbol=obj[1].name, source_offset=0,
               source_body_sha256=prior['sha'](code), target_body_sha256=prior['sha'](dst),
               source_hex=code.hex(), target_hex=dst.hex(), result=stats, relocations=rels,
               unwind=prior['unwind'](obj[0], obj[1], frame, img, True))
    return row, helpers


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    lib = runpy.run_path(str(PACKETS/'RE-004-fees-rate-array-rmp/census.py'))
    prior = runpy.run_path(str(PACKETS/'RE-004-fees-rate-tuple/census.py'))
    target = prior['target']
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    row, helpers = extract('a', lib, prior, img, fs)
    assert (row, helpers) == extract('b', lib, prior, img, fs)
    control = extract('control', lib, prior, img, fs)
    data = bytes.fromhex(row['source_hex'])
    rels = row['relocations']
    linked = lib['place'](V, data, rels)
    mask = {i for f in rels for i in range(f['offset'], f['offset']+4)}
    assert min(mask) >= 16 and len(mask) == 60
    twins = [v for v in fs.starts if img.read(v, 16) == data[:16] and fs.range_of(v)['end'] == v+N
             and all(i in mask or x == y for i, (x, y) in enumerate(zip(data, img.read(v, N))))]
    assert twins == [V], twins
    row['shapes'] = twins
    parent = 0x3c1bd60
    assert target.callers(img, fs, V) == [parent]
    seq = prior['instructions'](img, fs, parent)
    site, = [i.address for i in seq if i.bytes[0] == 0xe8 and i.mnemonic == 'call' and i.operands[0].imm == V]
    assert site == 0x3c1bf0b
    row['xref'] = dict(parent=fs.range_of(parent), site=site, context=img.read(site-24, 29).hex())
    for j, field in enumerate(rels):
        moved = rels[:]
        moved[j] = dict(field, symbol_va=field['symbol_va']+1)
        assert lib['place'](V, data, moved) != linked
    for bit in range(8*N):
        changed = bytearray(linked)
        changed[bit//8] ^= 1 << (bit%8)
        assert img.read(V, N) != changed
    assert img.read(V-1, N) != linked != img.read(V+1, N)
    print(hex(V), row['result']['raw_equal_bytes'], '/', N, 'raw', len(rels), 'fields',
          'caller', hex(site), 'unique shape', N*8, 'single-bit mutations rejected')
    print('control: 736 bytes, GOTPCREL f64 calls, extent mismatch')
    for d, h in helpers.items():
        print(hex(d), 'source/target', len(h['source_hex'])//2, len(h['target_hex'])//2,
              'placed' if 'unwind' in h else 'extent mismatch')
    # Check the other two direct helpers from separately compiled witnesses.
    packet = PACKETS/'RE-004-fees-inline-rate-array'
    new, = [r for r in json.loads((packet/'census.json').read_bytes())['records'] if r['start'] == NEW]
    src = (packet/'bodies.bin').read_bytes()[new['source_offset']:new['source_offset']+1314]
    assert lib['place'](NEW, src, new['relocations']) == img.read(NEW, 1314)
    copies = PACKETS/'RE-001-node115-exact-copy-registration/differing.json'
    day, = [r for r in json.loads(copies.read_bytes())['records'] if r['start'] == DAY]
    src = bytes.fromhex((PACKETS/'RE-004-node115-fee-day-rates-rmp/rebuilt.hex').read_text())
    assert prior['sha'](src) == day['source_body_sha256']
    for f, (offset, _, _, addr) in zip(day['relocations'], day['referents'], strict=True):
        assert f['offset'] == offset
        f['symbol_va'] = addr
    assert lib['place'](DAY, src, day['relocations']) == img.read(DAY, 750)
    print('separate builds placed: 0x419fe50 1314 and 0x3c1b380 750')
    doc = dict(target_sha256=target.SHA256, records=[row], helpers=helpers, control=control)
    for name, body in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(body)
        assert (HERE/name).read_bytes() == body


if __name__ == '__main__':
    main()
