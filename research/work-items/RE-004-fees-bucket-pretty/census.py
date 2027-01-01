"""RE-004 #3913. Fee bucket pretty JSON, node #115, ELF virtual addresses."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-bucket-pretty-'
VA, SIZE = 0x549ac10, 1103
KEYS = dict(zip([0x929bf8, 0x929bf9, 0x929550, 0x928f85, 0x929bf5, 0x929bf7], b'VUCrFT'))
ENTRY = [0x507a940] + [0x507d0f0] * 5
SLOTS = {
    'memcpy': (0x64df508, 'memcpy'),
    'Error6syntax': (0x64e0b08, 0x5c54800),
    'panic_const_add_overflow': (0x64df520, 0x1681da0),
    'panic_const_sub_overflow': (0x64df848, 0x1681e40),
}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    row = dict(id=WINDOW_PREFIX + '549ac10', target='node115', component='fees',
               label='UserFeeBucket pretty JSON nonzero fields', start=VA, end=VA+SIZE,
               target_body_sha256=r['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
               boundary_basis='Complete .text FDE and post-LTO STT_FUNC',
               source=dict(path=data, encoding='binary', offset=0, length=SIZE,
                           body_sha256=r['source_body_sha256']),
               evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[row], evidence_sha256={data: bodies_sha, evidence: census_sha})


def extract(run):
    symbols = {}
    hits = []
    for obj in sorted((ROOT / 'work/fees-bucket-pretty' / run).glob('probe.probe.*.rcgu.o')):
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for sym, kind, idx, value, size in syms:
            if kind != 2 or not size:
                continue
            symbols[sym] = size
            if 'Bucket' not in sym or '9serialize' not in sym:
                continue
            assert value == 0 and size == len(data[idx]) == SIZE
            rels = []
            for off, info, add in struct.iter_unpack('<QQq', data[names['.rela'+secs[idx]['name']]]):
                name, _, sec, pos, n = syms[info >> 32]
                k = info & 0xffffffff
                assert k in (2, 4, 9) and add == -4 and data[idx][off:off+4] == bytes(4)
                blob = data[sec][pos:pos+n or None] if k == 2 else b''
                rels.append(dict(offset=off, width=4, kind=k, addend=add,
                                 symbol=name or secs[sec]['name'], data_hex=blob.hex()))
            frames = []
            eh = data[names['.eh_frame']]
            for off, info, add in struct.iter_unpack('<QQq', data[names['.rela.eh_frame']]):
                if syms[info >> 32][2] == idx and add == value:
                    assert info & 0xffffffff == 2
                    length, ptr = struct.unpack_from('<II', eh, off-8)
                    cie = off-4-ptr
                    frames.append((eh[off-8:off-4+length], eh[cie:cie+24]))
            hits.append((sym, data[idx], rels, frames))
    (sym, body, fields, frames), = hits
    for field in fields:
        if field['kind'] == 4:
            field['compiled_callee_size'] = symbols[field['symbol']]
    return sym, body, fields, frames


def bind(fs, tools, fields):
    read, got, dyn, dynname = tools
    result = []
    keys, entries, grows, slots, locations = [], [], [], [], []
    for field in fields:
        row = field.copy()
        name = field['symbol']
        if field['kind'] == 2:
            blob = bytes.fromhex(field['data_hex'])
            if len(blob) == 1:
                va = list(KEYS)[len(keys)]
                assert blob == bytes([KEYS[va]]) == read(va, 1), 'field key'
                keys.append(va)
                label = 'key ' + blob.decode()
            else:
                assert len(blob) == 24 and '.data.rel.ro' in name
                va = [0x64ab600, 0x64ab5d0][len(locations)]
                locations.append(va)
                loc = read(va, 24)
                kind, _, path = dyn[va]
                assert kind == 8 and loc[16:] == blob[16:]
                length, line, column = struct.unpack_from('<QII', loc, 8)
                assert read(path, length).endswith(b'serde_json/src/ser.rs')
                label = f'Location ser.rs {line}:{column}'
        elif field['kind'] == 4:
            if 'serialize_entry' in name:
                va = ENTRY[len(entries)]
                entries.append(name)
                label = 'serialize_entry ' + ('V' if len(entries) == 1 else 'u64')
            else:
                assert 'do_reserve_and_handle' in name
                va = 0x5963a10
                grows.append(name)
                label = 'reserve'
            frame = fs.range_of(va)
            assert frame['start'] == va
            row['target_callee_size'] = frame['end']-va
        else:
            label, = [label for label in SLOTS if label in name]
            va, want = SLOTS[label]
            slots.append(va)
            assert got['address'] <= va < got['address'] + got['size']
            kind, symbol, add = dyn[va]
            if isinstance(want, str):
                assert kind == 6 and dynname(symbol) == want
            else:
                assert kind == 8 and add == want and fs.range_of(add)['start'] == add
                row['got_target'] = add
        row.update(label=label, symbol_va=va)
        result.append(row)
    assert keys == list(KEYS) and len(entries) == 6 and len(set(entries[1:])) == 1
    assert entries[0] != entries[1] and len(grows) == 5 and len(set(grows)) == 1
    assert slots == [v for v, _ in SLOTS.values()] and len(locations) == 2
    return result


def main():
    assert __debug__
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    frame = fs.range_of(VA)
    assert frame['start'] == VA and frame['end'] == VA+SIZE
    assert target.callers(img, fs, VA) == [0x5055890]
    site, = [a for a, dest in calls(img, fs, 0x5055890) if dest == VA]
    print('FDE', hex(frame['fde']), hex(VA), hex(VA+SIZE), 'caller 0x5055890 at', hex(site))
    sym, body, fields, frames = extract('a')
    assert (sym, body, fields, frames) == extract('b')
    rels = bind(fs, tools, fields)
    dst = img.read(VA, SIZE)
    direct = calls(img, fs, VA)
    assert direct == [(VA+r['offset']-1, r['symbol_va']) for r in rels if r['kind'] == 4]
    masks = [{k: r[k] for k in ('offset', 'width', 'kind', 'addend', 'label')} for r in rels]
    result = pretty.compare(body, dst, masks)
    assert result['relocation_qualified']
    placed = bytearray(body)
    for r in rels:
        off = r['offset']
        struct.pack_into('<i', placed, off, r['symbol_va']-VA-off-4)
        print(hex(off), r['label'], hex(r['symbol_va']))
    assert placed == dst
    for i in range(SIZE):
        corrupt = bytearray(dst)
        corrupt[i] ^= 1
        assert placed != corrupt
    (obj, cie), = frames
    fde = frame['fde']
    linked = img.read(fde, len(obj))
    assert obj[:4] == linked[:4] and obj[8:12] == bytes(4) and obj[12:] == linked[12:]
    assert cie == img.read(fde+4-int.from_bytes(linked[4:8], 'little'), 24)
    print('two builds agree, raw', result['raw_equal_bytes'], '/', SIZE,
          'placed', SIZE, 'CIE and CFI equal, low-bit flips rejected', SIZE)
    _, wrong, changed, _ = extract('wrong')
    assert wrong == body
    assert [(f['offset'], f['data_hex']) for f in changed if f['offset'] == 0x20c] == [(0x20c, '66')]
    try:
        bind(fs, tools, changed)
    except AssertionError as exc:
        assert str(exc) == 'field key'
        print('same code with lowercase f rejected at key +0x20c')
    else:
        raise AssertionError('missed key mismatch')
    twins = []
    for va in (0x28b9440, 0x3c1df50):
        other = fs.range_of(va)
        assert other['start'] == va and other['end'] == va+SIZE
        raw = img.read(va, SIZE)
        comparison = pretty.compare(body, raw, masks)
        assert comparison['relocation_qualified']
        edges = calls(img, fs, va)
        assert [a-va for a, _ in edges] == [a-VA for a, _ in direct]
        assert all(t != u for (_, t), (_, u) in zip(edges, direct, strict=True))
        print(hex(va), 'excluded, different call destinations', len(edges))
        twins.append(dict(start=va, target_body_sha256=pretty.sha(raw), direct=edges, result=comparison))
    row = dict(start=VA, end=VA+SIZE, source_offset=0, frame=frame, caller_site=site, symbol=sym, direct=direct,
               target_hex=dst.hex(), target_body_sha256=pretty.sha(dst), source_body_sha256=pretty.sha(body),
               relocations=rels, result=result, object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex(),
               excluded=twins)
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'bucket.rs').read_bytes()),
               records=[row])
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
