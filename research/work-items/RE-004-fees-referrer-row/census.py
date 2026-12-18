"""RE-004 #3913. Node #115 referrer-state MessagePack serializers, ELF virtual addresses."""
import json
import runpy
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-referrer-row-'
UNITS = [(0x51989b0, 1468, 'Vec', [0x2767640, 0x3c1f7c0]),
         (0x51981a0, 968, 'borrowed Vec', [0x2766e30, 0x3c1fd80])]
KEYS = {b'c': 0x91e532, b'n': 0x91e53f, b's': 0x91e54b, b'b': 0x91e545, b'n_per_bucket': 0x91e697}
EDGE = {
    'write_map_len': (0x57cdfd0, 0x57ce100), 'write_array_len': (0x57cee80, 0x57ceba0),
    'write_str': (0x57cf5d0, 0x57cf860), 'write_uint': (0x57cfd20, 0x57d00b0),
    'do_reserve_and_handle': (0x5963a10, None), '_Unwind_Resume': (0x63f0a50,)*2,
    'collect_seq': (0x52af7b0, 0x52bba60), 'PartialEq': (0x4e07ec0,)*2,
    'drop_in_place': (0x4e4dc80,)*2,
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    rows = []
    for i, (r, (va, size, label, _)) in enumerate(zip(records, UNITS, strict=True)):
        assert r['start'] == va and r['end'] == va+size and r['result']['relocation_qualified']
        rows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                         label='FeeTracker referrer_states row MessagePack ' + label,
                         start=va, end=va+size, target_body_sha256=r['target_body_sha256'],
                         source_kind='Rust 1.95.0 ThinLTO Referrer::serialize',
                         boundary_basis='Complete .text FDE and post-LTO STT_FUNC',
                         source=dict(path=data, encoding='binary', offset=r['source_offset'],
                                     length=size, body_sha256=r['source_body_sha256']),
                         evidence=evidence,
                         relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=rows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def extract(run):
    files = sorted((ROOT/'work/fees-referrer-row'/run).glob('user.user.*.rcgu.o'))
    units, sizes = {}, {}
    defs = pretty.definitions(files)
    for obj in files:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for sym, kind, idx, value, size in syms:
            if kind != 2 or not size:
                continue
            sizes[sym] = size
            if '8Referrer' not in sym or '9serialize' not in sym or '9OnlyBytes' in sym:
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
    assert set(units) == {1057, 1468, 968}
    for _, _, fields, *_ in units.values():
        for f in fields:
            if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume':
                f['compiled_callee_size'] = sizes[f['symbol']]
    return units


# Both packets have the same personality, PLT and cleanup conventions.
row = runpy.run_path(str(HERE.parent / 'RE-004-fees-user-row/census.py'))
references, unwind = row['references'], row['unwind']


def bind(fields, i, fs, read):
    bound, keys = [], []
    for field in fields:
        f = field.copy()
        sym = f['symbol']
        if f['kind'] == 2:
            blob = bytes.fromhex(f['data_hex'])
            va = KEYS[blob]
            assert blob == read(va, len(blob))
            label = 'data ' + blob.decode()
            keys.append(blob)
        elif f['kind'] == 9:
            assert 'panic_in_cleanup' in sym
            va, label = 0x64df4c0, 'panic_in_cleanup'
        else:
            label, = [k for k in EDGE if k in sym]
            if label in ('PartialEq', 'drop_in_place', 'collect_seq'):
                assert '7Address' in sym and '5Timed' in sym
            va = EDGE[label][i]
            assert va is not None
            if label != '_Unwind_Resume':
                fr = fs.range_of(va)
                assert fr['start'] == va
                f['target_callee_size'] = fr['end'] - va
        f.update(label=label, symbol_va=va)
        bound.append(f)
    assert keys == ([] if i == 0 else list(KEYS))
    return bound


def supporting(run, records, fs, tools):
    # No registration here. Check the four same-size helpers and report
    # second-level references without assuming they are equivalent.
    read, _, dyn, _ = tools
    wanted = {}
    for row in records:
        for f in row['relocations']:
            if 'compiled_callee_size' in f and f['compiled_callee_size'] == f['target_callee_size']:
                wanted[f['symbol']] = f['symbol_va']
    assert set(wanted.values()) == {0x57cdfd0, 0x57cee80, 0x5963a10, 0x4e4dc80}
    rows = []
    for obj in sorted((ROOT/'work/fees-referrer-row'/run).glob('user.user.*.rcgu.o')):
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
                name = syms[info >> 32][0]
                k = info & 0xffffffff
                assert k in (2, 4, 9) and add == -4 and body[off:off+4] == bytes(4)
                dest = va+off+4+struct.unpack_from('<i', raw, off)[0]
                if k == 9:
                    assert dyn[dest][0] == 8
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
    image = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    references(image, tools, fs)
    a = extract('a')
    assert a == extract('b')
    wrong = extract('wrong')
    parent = 0x5279c20
    read, _, dyn, _ = tools
    assert read(0x56799f3, 7) == b'\x48\x8d\x35' + struct.pack('<i', 0x9290f0-0x56799fa)
    assert read(0x9290f0, 15) == b'referrer_states'
    assert read(0x5679a11, 13) == bytes.fromhex('498db7f80000004889e74c89f2')
    for caller, site, dest in [
        (0x56795d0, 0x5679a1e, 0x4da9070), (0x4da9070, 0x4da913d, parent),
        (0x52af7b0, 0x52af91b, 0x531a550), (0x531a550, 0x531a688, 0x5198040),
        (0x52bba60, 0x52bbd55, 0x531fe80), (0x52bba60, 0x52bbe20, 0x5197c10),
        (0x531fe80, 0x531ff84, 0x57cf860),
    ]:
        assert fs.range_of(caller)['start'] == caller and fs.range_of(dest)['start'] == dest
        assert (site, dest) in calls(img, fs, caller)
        print(hex(caller), hex(site), '->', hex(dest))
    assert read(0x52bbc24, 4) == bytes.fromhex('498d4520')
    assert read(0x52bbc30, 4) == bytes.fromhex('498d5d14')
    assert read(0x531ff6b, 19) == bytes.fromhex('be2a000000b9140000004531c0ff158a4d1c01')
    assert dyn[0x64e4d08] == (8, 0, 0x2eabb50)
    assert fs.range_of(0x2eabb50)['start'] == 0x2eabb50
    assert read(0x2eabb62, 5) == bytes.fromhex('66c7073078')
    assert read(0x2eabb89, 7) == bytes.fromhex('488d05b0a15afd')
    assert read(0x455d40, 16) == b'0123456789abcdef'
    print('address key 42/20, flag 0, GOT 0x64e4d08 -> 0x2eabb50, 0x prefix and lowercase table')
    records, bodies = [], b''
    for i, (va, size, label, twins) in enumerate(UNITS):
        sym, body, fields, obj, cie, lsda = a[size]
        assert '10Serializer' + ('I' if i == 0 else 'QI') + 'NtNt' in sym
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+size
        assert target.callers(img, fs, va) == [parent]
        sites = [pc for pc, dest in calls(img, fs, parent) if dest == va]
        assert sites
        raw = img.read(va, size)
        rels = bind(fields, i, fs, tools[0])
        direct = calls(img, fs, va)
        assert direct == [(va+r['offset']-1, r['symbol_va']) for r in rels if r['kind'] == 4]
        masks = [{k: r[k] for k in ('offset', 'width', 'kind', 'addend', 'label')} for r in rels]
        result = pretty.compare(body, raw, masks)
        assert result['relocation_qualified']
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
        # Uppercase T changes immediate bytes in the owned writer. With
        # a borrowed writer, the new code can only be rejected via data.
        _, changed, bad_fields, *_ = wrong[size]
        if i:
            assert changed == body
            try:
                bind(bad_fields, i, fs, tools[0])
            except KeyError as exc:
                assert exc.args == (b'n_per_buckeT',)
            else:
                raise AssertionError('uppercase key accepted')
            print('wrong n_per_buckeT, identical code rejected by key reference')
        else:
            diff = [n for n in range(size) if changed[n] != body[n]]
            assert len(diff) == 1 and body[diff[0]] == 116 and changed[diff[0]] == 84
            print('wrong n_per_buckeT rejected at immediate', hex(diff[0]))
        frames = unwind(frame, obj, cie, lsda, tools)
        print(result['raw_equal_bytes'], '/', size, 'raw,', len(rels), 'fields, placement equal,',
              size*8, 'bit flips rejected, CFI equal, LSDA', hex(frames['lsda_va']), len(lsda))
        excluded = []
        for t in twins:
            other = fs.range_of(t)
            assert other['start'] == t
            dst = img.read(t, other['end']-t)
            edges = calls(img, fs, t)
            assert len(dst) != size or edges != [(pc-va+t, d) for pc, d in direct]
            excluded.append(dict(start=t, size=len(dst), sha256=pretty.sha(dst), direct=edges))
            print('excluded copy', hex(t), len(dst), 'bytes,', len(edges), 'direct calls')
        records.append(dict(start=va, end=va+size, frame=frame, source_offset=len(bodies),
                            symbol=sym, target_hex=raw.hex(), target_body_sha256=pretty.sha(raw),
                            source_body_sha256=pretty.sha(body), relocations=rels, result=result,
                            unwind=frames, direct=direct, parent=parent, sites=sites, excluded=excluded))
        bodies += body
    sym, body, fields, *_ = a[1057]
    va = 0x5198570
    frame = fs.range_of(va)
    assert frame['start'] == va and frame['end'] == va+1073
    assert target.callers(img, fs, va) == [0x5043aa0]
    assert (0x5043e8d, va) in calls(img, fs, 0x5043aa0)
    raw = img.read(va, 1073)
    print('pretty JSON', hex(va), len(body), 'vs', len(raw), 'rejected, no masks')
    negative = dict(start=va, frame=frame, symbol=sym, target_hex=raw.hex(),
                    source_hex=body.hex(), fields=fields, direct=calls(img, fs, va),
                    source_sha256=pretty.sha(body), target_sha256=pretty.sha(raw))
    helpers = supporting('a', records, fs, tools)
    assert helpers == supporting('b', records, fs, tools)
    for h in helpers:
        print('helper', hex(h['start']), h['result']['bytes'], 'bytes equal outside',
              len(h['fields']), 'relocations, no credit')
    doc = dict(helpers=helpers, target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'referrer.rs').read_bytes()),
               records=records, negative=negative)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
