"""RE-004 #3913. Node #115 pretty JSON row serializers, ELF virtual addresses."""
import json
import runpy
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-pretty-rows-'
UNITS = [(0x5198570, 1073, 'referrer', [0x2767200, 0x3c1f380]),
         (0x54984e0, 1193, 'user', [0x28b7450, 0x3c1ca20])]
TYPES = {'referrer': '8Referrer', 'user': '6FeeRow'}
KEYS = [{b'c': 0x91e532, b'n': 0x91e53f, b's': 0x91e54b, b'b': 0x91e545, b'n_per_bucket': 0x91e697},
        {b'r': 0x928f85, b'F': 0x929bf5, b'm': 0x928f14, b'l': 0x929bf6, b'T': 0x929bf7}]
ENTRIES = [{'6String': 0x509b8a0, 'entryeyE': 0x507d670, '5Timed': 0x508ef40},
           {'7Address': 0x506ecf0, '9DayParent': 0x5070190, 'Ayj3_': 0x506b9c0,
            '9NaiveDate': 0x5084dd0, 'Ayj6_': 0x5073440}]
MAPS = {'5Timed': (0x4e07ec0, 0x4e4dc80), 'Ayj3_': (0x4e07520, 0x4e522a0),
        'Ayj6_': (0x4e086d0, 0x4e4dee0)}
GOT = {'memcpy': (0x64df508, 'memcpy'), 'Error6syntax': (0x64e0b08, 0x5c54800),
       'panic_const_add_overflow': (0x64df520, 0x1681da0),
       'panic_const_sub_overflow': (0x64df848, 0x1681e40),
       'panic_in_cleanup': (0x64df4c0, 0x1680cab)}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    rows = []
    for i, (r, (va, size, label, _)) in enumerate(zip(records, UNITS, strict=True)):
        assert r['start'] == va and r['end'] == va+size and r['result']['relocation_qualified']
        rows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                         label='FeeTracker pretty JSON ' + label + ' row',
                         start=va, end=va+size, target_body_sha256=r['target_body_sha256'],
                         source_kind='Rust 1.95.0 ThinLTO Serialize with PrettyFormatter',
                         boundary_basis='Complete .text FDE and post-LTO STT_FUNC',
                         source=dict(path=data, encoding='binary', offset=r['source_offset'],
                                     length=size, body_sha256=r['source_body_sha256']),
                         evidence=evidence,
                         relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=rows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def extract(run, ty):
    files = sorted((ROOT/'work/fees-pretty-rows'/run/ty).glob('user.user.*.rcgu.o'))
    units, sizes = {}, {}
    defs = pretty.definitions(files)
    locations = {}
    for obj in files:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for name, kind, idx, pos, n in syms:
            if kind != 1 or not idx or n != 24 or not secs[idx]['name'].startswith('.data.rel.ro'):
                continue
            if data[idx][pos+16:pos+24] not in (struct.pack('<II', x, 9) for x in (2022, 2032)):
                continue
            off, info, add = struct.unpack('<QQq', data[names['.rela'+secs[idx]['name']]])
            assert off == pos and info & 0xffffffff == 1
            s, _, sec, start, _ = syms[info >> 32]
            length, = struct.unpack_from('<Q', data[idx], pos+8)
            raw = data[sec][start:] if sec else defs[s][1]
            path = raw[add:add+length]
            assert len(path) == length and path.endswith(b'serde_json-1.0.154/src/ser.rs')
            locations[name] = length
    for obj in files:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for sym, kind, idx, value, size in syms:
            if kind != 2 or not size:
                continue
            sizes[sym] = size
            if TYPES[ty] not in sym or '9serialize' not in sym or '15PrettyFormatter' not in sym:
                continue
            assert value == 0 and size == len(data[idx]) and size not in units
            fields = []
            for off, info, add in struct.iter_unpack('<QQq', data[names['.rela.text.'+sym]]):
                name, _, sec, pos, n = syms[info >> 32]
                k = info & 0xffffffff
                assert k in (2, 4, 9) and add == -4 and data[idx][off:off+4] == bytes(4)
                blob = b''
                if k == 2:
                    blob = data[sec][pos:pos+n or None] if sec else defs[name][1]
                    if len(blob) == 24:
                        assert locations[name] == int.from_bytes(blob[8:16], 'little')
                fields.append(dict(offset=off, width=4, kind=k, addend=add,
                                   symbol=name or secs[sec]['name'], data_hex=blob.hex()))
            eh = data[names['.eh_frame']]
            rels = {off: (syms[info >> 32][2], info & 0xffffffff, add)
                    for off, info, add in struct.iter_unpack('<QQq', data[names['.rela.eh_frame']])}
            off, = [x for x, v in rels.items() if v == (idx, 2, 0)]
            length, ptr = struct.unpack_from('<II', eh, off-8)
            cie = off-4-ptr
            li = names['.gcc_except_table.'+sym]
            assert rels[off+9] == (li, 2, 0) and '.rela.gcc_except_table.'+sym not in names
            units[size] = (sym, data[idx], fields, eh[off-8:off-4+length], eh[cie:cie+32], data[li])
    assert len(units) == 1
    for _, _, fields, *_ in units.values():
        for f in fields:
            if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume':
                f['compiled_callee_size'] = sizes[f['symbol']]
    return next(iter(units.values()))


# Both packets have the same personality, PLT and cleanup conventions.
row = runpy.run_path(str(HERE.parent / 'RE-004-fees-user-row/census.py'))
references = row['references']


def unwind(frame, obj, cie, lsda, tools):
    read, _, dyn, _ = tools
    fde = frame['fde']
    length, = struct.unpack('<I', read(fde, 4))
    linked = read(fde, length+4)
    extra = len(obj)-len(linked)
    assert extra == {0x5198570: 0, 0x54984e0: 4}[frame['start']]
    assert obj[len(linked):] == bytes(extra)  # DW_CFA_nop

    def pointer(at):
        return at + struct.unpack('<i', read(at, 4))[0]
    cv = fde+4-struct.unpack_from('<I', linked, 4)[0]
    lv = pointer(fde+17)
    assert obj[12:17] == linked[12:17] and obj[16] == 4
    assert obj[21:len(linked)] == linked[21:] and pointer(fde+8) == frame['start']
    assert linked[12:16] == struct.pack('<I', frame['end']-frame['start'])
    link_cie = read(cv, len(cie))
    assert cie[:19] == link_cie[:19] and cie[23:] == link_cie[23:]
    assert pointer(cv+19) == 0x64efa28 and dyn[0x64efa28] == (8, 0, 0x5cad7b0)
    assert lsda == read(lv, len(lsda))
    return dict(extra_object_nops=extra, object_fde=obj.hex(), target_fde=linked.hex(), cie_va=cv, object_cie=cie.hex(),
                target_cie=link_cie.hex(), lsda_va=lv, lsda=lsda.hex())


def bind(fields, i, tools, fs):
    read, got, dyn, dynname = tools
    bound, keys = [], []
    for original in fields:
        f = original.copy()
        sym = f['symbol']
        if f['kind'] == 2:
            data = bytes.fromhex(f['data_hex'])
            if len(data) == 24:
                line, col = struct.unpack_from('<II', data, 16)
                assert col == 9 and line in (2022, 2032)
                va = [(0x64a3b90, 0x64a3b78), (0x64ab600, 0x64ab5d0)][i][line == 2032]
                assert read(va+16, 8) == data[16:]
                assert dyn[va] == (8, 0, 0x449ad3)
                length, = struct.unpack('<Q', read(va+8, 8))
                assert length == 59 and read(dyn[va][2], length).endswith(pretty.SER_RS)
                label = f'ser.rs {line}:{col}'
                # The build path length depends on the checkout. Retain only
                # the line/column after checking the path in both objects.
                f.pop('data_hex')
                f.update(target_path_length=length, line_col_hex=data[16:].hex())
            else:
                va = KEYS[i][data]
                assert read(va, len(data)) == data
                label = 'key '+data.decode()
                keys.append(data)
        elif f['kind'] == 9:
            label, = [name for name in GOT if name in sym]
            va, dest = GOT[label]
            assert got['address'] <= va < got['address'] + got['size']
            if dest == 'memcpy':
                k, idx, add = dyn[va]
                assert (k, dynname(idx), add) == (6, dest, 0)
            else:
                assert dyn[va] == (8, 0, dest) and fs.range_of(dest)['start'] == dest
            f['got_target'] = dest
        else:
            if 'serialize_entry' in sym:
                tag, = [s for s in ENTRIES[i] if s in sym]
                va = ENTRIES[i][tag]
                label = 'entry '+keys[-1].decode()
            elif '5L1Map' in sym:
                tag, = [s for s in MAPS if s in sym]
                name, = [s for s in ('PartialEq', 'drop_in_place') if s in sym]
                label = name+' '+tag
                va = MAPS[tag][name == 'drop_in_place']
            elif 'do_reserve_and_handle' in sym:
                va, label = 0x5963a10, 'reserve'
            else:
                assert sym == '_Unwind_Resume'
                va, label = 0x63f0a50, sym
            if sym != '_Unwind_Resume':
                frame = fs.range_of(va)
                assert frame['start'] == va
                f['target_callee_size'] = frame['end'] - va
        f.update(symbol_va=va, label=label)
        bound.append(f)
    assert keys == list(KEYS[i])
    return bound


def supporting(run, ty, records, fs, tools):
    # No registration here. Check the same-size helpers and report
    # second-level references without assuming they are equivalent.
    read, _, dyn, _ = tools
    wanted = {}
    for row in records:
        for f in row['relocations']:
            if 'compiled_callee_size' in f and f['compiled_callee_size'] == f['target_callee_size']:
                wanted[f['symbol']] = f['symbol_va']

    rows = []
    for obj in sorted((ROOT/'work/fees-pretty-rows'/run/ty).glob('user.user.*.rcgu.o')):
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for sym, kind, idx, pos, size in syms:
            if sym not in wanted or kind != 2 or not size:
                continue
            va = wanted.pop(sym)
            body = data[idx]
            assert pos == 0 and len(body) == size == fs.range_of(va)['end'] - va
            raw = read(va, size)
            fields = []
            for off, info, add in struct.iter_unpack('<QQq', data[names['.rela'+secs[idx]['name']]]):
                name = syms[info >> 32][0] or secs[syms[info >> 32][2]]['name']
                k = info & 0xffffffff
                assert k in (2, 4, 9) and add == -4 and body[off:off+4] == bytes(4)
                dest = va+off+4+struct.unpack_from('<i', raw, off)[0]
                if k == 9:
                    assert dyn[dest][0] in (6, 8)
                if k == 4 and dest != 0x63f0a50:
                    assert fs.range_of(dest)['start'] == dest
                fields.append(dict(offset=off, width=4, kind=k, addend=add, label=name, observed_va=dest,
                                   relative_target=dyn[dest][2] if k == 9 else None))
            masks = [{k: f[k] for k in ('offset', 'width', 'kind', 'addend', 'label')} for f in fields]
            result = pretty.compare(body, raw, masks)
            assert result['relocation_qualified']
            rows.append(dict(start=va, symbol=sym, source_hex=body.hex(), target_hex=raw.hex(),
                             fields=fields, result=result))
    assert not wanted
    return sorted(rows, key=lambda r: r['start'])


def main():
    assert __debug__
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    read = tools[0]
    references(image, tools, fs)
    for pc, addr, key in [(0x54997bf, 0x9290e5, b'user_states'),
                          (0x549982f, 0x9290f0, b'referrer_states')]:
        assert read(pc, 7) == b'\x48\x8d\x35'+struct.pack('<i', addr-pc-7)
        assert read(addr, len(key)) == key
    assert read(0x54997dd, 7) == bytes.fromhex('488db3b0000000')
    assert read(0x5499828, 7) == bytes.fromhex('488d8bf8000000')
    for caller, site, dest in [(0x54996a0, 0x5499815, 0x5040550),
                               (0x54996a0, 0x549983e, 0x509d1c0),
                               (0x509d1c0, 0x509d2c8, 0x5043aa0)]:
        assert fs.range_of(caller)['start'] == caller
        assert target.callers(img, fs, dest) == [caller]
        assert (site, dest) in calls(img, fs, caller)
        print(hex(caller), hex(site), '->', hex(dest))
    records, bodies = [], b''
    for i, (va, size, label, twins) in enumerate(UNITS):
        a = extract('a', label)
        assert a == extract('b', label)
        sym, body, fields, obj, cie, lsda = a
        assert len(body) == size
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+size
        parent = [0x5043aa0, 0x5040550][i]
        assert target.callers(img, fs, va) == [parent]
        sites = [pc for pc, dest in calls(img, fs, parent) if dest == va]
        assert sites == [[0x5043e8d], [0x504083d]][i]
        raw = img.read(va, size)
        rels = bind(fields, i, tools, fs)
        direct = calls(img, fs, va)
        assert direct == [(va+r['offset']-1, r['symbol_va']) for r in rels if r['kind'] == 4]
        masks = [{k: r[k] for k in ('offset', 'width', 'kind', 'addend', 'label')} for r in rels]
        result = pretty.compare(body, raw, masks)
        assert result['relocation_qualified'], result
        print(hex(va), label, 'parent sites', [hex(x) for x in sites])
        placed = bytearray(body)
        for r in rels:
            off = r['offset']
            struct.pack_into('<i', placed, off, r['symbol_va']-va-off-4)
            print(hex(off), r['label'], hex(r['symbol_va']))
        assert placed == raw
        for pos in range(size):
            for bit in range(8):
                bad = bytearray(raw)
                bad[pos] ^= 1 << bit
                assert bad != placed
        # Wrong key, unchanged code. Only the data binding distinguishes this case.
        bad_key = [b'n_per_buckeT', b'f'][i]
        wrong = [dict(r) for r in fields]
        key = next(r for r in wrong if r['data_hex'] == [b'n_per_bucket', b'F'][i].hex())
        key['data_hex'] = bad_key.hex()
        try:
            bind(wrong, i, tools, fs)
        except KeyError as exc:
            assert exc.args == (bad_key,)
        else:
            raise AssertionError('wrong key accepted')
        frames = unwind(frame, obj, cie, lsda, tools)
        print(result['raw_equal_bytes'], '/', size, 'raw,', len(rels), 'fields, placement equal,',
              size*8, 'bit flips and', bad_key, 'rejected, extra object CFI nops', frames['extra_object_nops'], 'LSDA', hex(frames['lsda_va']), len(lsda))
        excluded = []
        masked = {j for f in rels for j in range(f['offset'], f['offset']+4)}
        copies = []
        for start, end in zip(fs.starts, fs.starts[1:]):
            if start == va or end-start < size:
                continue
            dst = img.read(start, size)
            if any(x != y and j not in masked for j, (x, y) in enumerate(zip(raw, dst))):
                continue
            if fs.range_of(start)['end'] == start+size:
                copies.append(start)
        assert copies == twins
        for t in twins:
            other = fs.range_of(t)
            assert other['start'] == t
            dst = img.read(t, other['end']-t)
            edges = calls(img, fs, t)
            assert [pc-t for pc, _ in edges] == [pc-va for pc, _ in direct]
            changes = sum(d != e for (_, d), (_, e) in zip(edges, direct, strict=True))
            assert changes == len(direct)-1
            excluded.append(dict(start=t, size=len(dst), sha256=pretty.sha(dst), direct=edges))
            print('excluded copy', hex(t), len(dst), 'bytes,', changes, 'of', len(edges), 'direct calls differ')
        source = HERE.parent / f'RE-004-fees-{label}-row' / f'{label}.rs'
        records.append(dict(start=va, end=va+size, frame=frame, source_offset=len(bodies),
                            rust_sha256=pretty.sha(source.read_bytes()),
                            symbol=sym, target_hex=raw.hex(), target_body_sha256=pretty.sha(raw),
                            source_body_sha256=pretty.sha(body), relocations=rels, result=result,
                            unwind=frames, direct=direct, parent=parent, sites=sites, excluded=excluded))
        helpers = supporting('a', label, records[-1:], fs, tools)
        assert helpers == supporting('b', label, records[-1:], fs, tools)
        for h in helpers:
            print('support', hex(h['start']), h['result']['raw_equal_bytes'], '/',
                  h['result']['bytes'], 'raw, equal outside object fields, no credit')
        records[-1]['support'] = helpers
        bodies += body
    doc = dict(target_sha256=target.SHA256, records=records)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
