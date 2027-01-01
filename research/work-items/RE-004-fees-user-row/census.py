"""RE-004 #3913. Node #115 fee row serializers, ELF virtual addresses."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-user-row-'
UNITS = [(0x5498990, 1866, 'Vec', [0x28b6790, 0x3c1c2d0]),
         (0x54990e0, 1343, 'borrowed Vec', [0x28b6ee0, 0x3c1bd60])]
KEYS = {b'r': 0x928f85, b'F': 0x929bf5, b'm': 0x928f14, b'l': 0x929bf6,
        b'T': 0x929bf7, b'Address': 0x935ee7}
# Owned, borrowed. v0 encodes [u64;3] and [u64;6] as Ayj3_ and Ayj6_.
EDGE = {
    'write_map_len': (0x57cdfd0, 0x57ce100), 'write_array_len': (0x57cee80, 0x57ceba0),
    'serialize_newtype_struct': (0x52f15d0, 0x52f7bf0), 'DayParent': (0x5499a20, 0x549a430),
    'collect_str': (0x53073f0, 0x53072d0), 'do_reserve_and_handle': (0x5963a10, None),
    'write_str': (None, 0x57cf860), '_Unwind_Resume': (0x63f0a50,)*2,
    'collect_seq/32': (0x52da4c0, 0x52bfd30), 'collect_seq/56': (0x52c82b0, 0x5280260),
    'PartialEq/32': (0x4e07520,)*2, 'PartialEq/56': (0x4e086d0,)*2,
    'drop_in_place/32': (0x4e522a0,)*2, 'drop_in_place/56': (0x4e4dee0,)*2,
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    rows = []
    for i, (r, (va, size, label, _)) in enumerate(zip(records, UNITS, strict=True)):
        assert r['start'] == va and r['end'] == va+size and r['result']['relocation_qualified']
        rows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                         label='FeeTracker user_states row MessagePack ' + label,
                         start=va, end=va+size, target_body_sha256=r['target_body_sha256'],
                         source_kind='Rust 1.95.0 ThinLTO FeeRow::serialize',
                         boundary_basis='Complete .text FDE and post-LTO STT_FUNC',
                         source=dict(path=data, encoding='binary', offset=r['source_offset'],
                                     length=size, body_sha256=r['source_body_sha256']),
                         evidence=evidence,
                         relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=rows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def extract(run):
    files = sorted((ROOT/'work/fees-user-row'/run).glob('user.user.*.rcgu.o'))
    units, sizes = {}, {}
    defs = pretty.definitions(files)
    for obj in files:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for sym, kind, idx, value, size in syms:
            if kind != 2 or not size:
                continue
            sizes[sym] = size
            if '6FeeRow' not in sym or '9serialize' not in sym or '9OnlyBytes' in sym:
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
    assert set(units) == {1193, 1866, 1343}
    for _, _, fields, *_ in units.values():
        for f in fields:
            if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume':
                f['compiled_callee_size'] = sizes[f['symbol']]
    return units


def references(image, tools, fs):
    read, got, dyn, dynname = tools
    assert read(0x63f0a50, 2) == b'\xff\x25'
    slot = 0x63f0a56 + struct.unpack('<i', read(0x63f0a52, 4))[0]
    plt, = [s for s in pretty.sections(image) if s['name'] == '.rela.plt']
    _, info, add = [r for r in struct.iter_unpack('<QQq', read(plt['address'], plt['size']))
                    if r[0] == slot][0]
    assert slot == 0x64ee178 and info & 0xffffffff == 7 and add == 0
    assert dynname(info >> 32) == '_Unwind_Resume'
    assert got['address'] <= 0x64df4c0 < got['address'] + got['size']
    assert dyn[0x64df4c0] == (8, 0, 0x1680cab)
    assert fs.range_of(0x1680cab)['start'] == 0x1680cab
    print('_Unwind_Resume PLT 0x63f0a50 slot', hex(slot), 'cleanup GOT 0x64df4c0 -> 0x1680cab')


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
            name, = {k.split('/')[0] for k in EDGE if k.split('/')[0] in sym}
            label = name
            if name in ('PartialEq', 'drop_in_place', 'collect_seq'):
                stride, = [width for tag, width in [('Ayj3_', 32), ('Ayj6_', 56)] if tag in sym]
                label += '/' + str(stride)
            va = EDGE[label][i]
            assert va is not None
            if label != '_Unwind_Resume':
                fr = fs.range_of(va)
                assert fr['start'] == va
                f['target_callee_size'] = fr['end'] - va
        f.update(label=label, symbol_va=va)
        bound.append(f)
    assert keys == ([b'Address'] if i == 0 else [b'r', b'Address', b'F', b'm', b'l', b'T'])
    return bound


def unwind(frame, obj, cie, lsda, tools):
    read, _, dyn, _ = tools
    fde = frame['fde']
    linked = read(fde, len(obj))
    def pointer(at):
        return at + struct.unpack('<i', read(at, 4))[0]
    cv = fde+4-struct.unpack_from('<I', linked, 4)[0]
    lv = pointer(fde+17)
    assert obj[:4] == linked[:4] and obj[12:17] == linked[12:17] and obj[16] == 4
    assert obj[21:] == linked[21:] and pointer(fde+8) == frame['start']
    assert linked[12:16] == struct.pack('<I', frame['end']-frame['start'])
    link_cie = read(cv, len(cie))
    assert cie[:19] == link_cie[:19] and cie[23:] == link_cie[23:]
    assert pointer(cv+19) == 0x64efa28 and dyn[0x64efa28] == (8, 0, 0x5cad7b0)
    assert lsda == read(lv, len(lsda))
    return dict(object_fde=obj.hex(), target_fde=linked.hex(), cie_va=cv, object_cie=cie.hex(),
                target_cie=link_cie.hex(), lsda_va=lv, lsda=lsda.hex())


def supporting(run, records, fs, tools):
    # No registration here. Check the seven same-size helpers and report
    # second-level references without assuming they are equivalent.
    read, _, dyn, _ = tools
    wanted = {}
    for row in records:
        for f in row['relocations']:
            if 'compiled_callee_size' in f and f['compiled_callee_size'] == f['target_callee_size']:
                wanted[f['symbol']] = f['symbol_va']
    assert set(wanted.values()) == {0x57cdfd0, 0x57cee80, 0x53073f0, 0x53072d0,
                                    0x5963a10, 0x4e522a0, 0x4e4dee0}
    rows = []
    for obj in sorted((ROOT/'work/fees-user-row'/run).glob('user.user.*.rcgu.o')):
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
    parent = 0x528ece0
    tracker = calls(img, fs, 0x56795d0)
    link, = [pc for pc, dest in tracker if dest == parent]
    key = img.read(0x56799b2, 12)
    assert key[:3] == b'\x48\x8d\x35' and 0x56799b9+struct.unpack_from('<i', key, 3)[0] == 0x9290e5
    assert key[7:] == bytes.fromhex('ba0b000000') and (0x56799c1, 0x57cf860) in tracker
    assert link == 0x56799dd and img.read(0x56799d0, 7) == bytes.fromhex('498d97b0000000')
    assert img.read(0x9290e5, 11) == b'user_states'
    print('0x56795d0 user_states calls', hex(parent), 'at', hex(link))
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
        # Lowercase f changes immediate bytes in the owned writer. With
        # a borrowed writer, the new code can only be rejected via data.
        _, changed, bad_fields, *_ = wrong[size]
        if i:
            assert changed == body
            try:
                bind(bad_fields, i, fs, tools[0])
            except KeyError as exc:
                assert exc.args == (b'f',)
            else:
                raise AssertionError('lowercase key accepted')
            print('wrong f, identical code rejected by key reference')
        else:
            diff = [n for n in range(size) if changed[n] != body[n]]
            assert len(diff) == 1 and body[diff[0]] == 70 and changed[diff[0]] == 102
            print('wrong f rejected at immediate', hex(diff[0]))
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
    sym, body, fields, *_ = a[1193]
    va = 0x54984e0
    frame = fs.range_of(va)
    assert frame['start'] == va and frame['end'] == va+len(body)
    assert target.callers(img, fs, va) == [0x5040550]
    raw = img.read(va, len(body))
    masks = [dict(offset=f['offset'], width=4, kind=f['kind'], addend=-4,
                  label=f['symbol']) for f in fields]
    result = pretty.compare(body, raw, masks)
    assert not result['relocation_qualified']
    print('pretty JSON', hex(va), len(body), 'rejected, differences outside fields',
          len(result['non_relocation_difference_offsets']))
    negative = dict(start=va, frame=frame, symbol=sym, target_hex=raw.hex(),
                    source_hex=body.hex(), fields=fields, result=result)
    helpers = supporting('a', records, fs, tools)
    assert helpers == supporting('b', records, fs, tools)
    for h in helpers:
        print('helper', hex(h['start']), h['result']['bytes'], 'bytes equal outside',
              len(h['fields']), 'relocations, no credit')
    doc = dict(helpers=helpers, target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'user.rs').read_bytes()),
               records=records, negative=negative)
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
