"""RE-004 #3913. FeeTracker total_fees_collected field in node #115."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-total-field-'
VA, SIZE = 0x3d2c1d0, 193
PARENT = 0x3c1cf50
CALLS = dict(serialize_key=0x4713ba0, serialize_i64=0x41d5380, do_reserve_and_handle=0x43bd910)
DEST = [0x7b9cdf, 0x4713ba0, 0x41d5380, 0x64e0b08, 0x7db8e6, 0x6493ad0, 0x64df730, 0x43bd910]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    row = dict(id=WINDOW_PREFIX + '3d2c1d0', target='node115', component='fees',
               dependency='vendored-crates', label='serde_json pretty FeeTracker total_fees_collected field',
               start=VA, end=VA+SIZE, target_body_sha256=r['target_body_sha256'],
               source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
               source=dict(path=data, encoding='binary', offset=0, length=SIZE,
                           body_sha256=r['source_body_sha256']),
               evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[row], evidence_sha256={data: bodies_sha, evidence: census_sha})


def extract(run):
    obj, = (ROOT/'work/fees-total-field'/run).glob('probe.probe.*.rcgu.o')
    secs, data, names, syms = pretty.parse(obj.read_bytes())
    name, _, idx, start, n = next(s for s in syms if s[1] == 2 and '5total' in s[0])
    assert start == 0 and n == SIZE == len(data[idx])
    fields = []
    for off, info, add in struct.iter_unpack('<QQq', data[names['.rela'+secs[idx]['name']]]):
        sym, _, sec, pos, size = syms[info >> 32]
        section = secs[sec]['name']
        kind = info & 0xffffffff
        blob = data[sec][pos:pos+size or None] if kind == 2 else b''
        assert add == -4 and data[idx][off:off+4] == bytes(4)
        fields.append(dict(offset=off, kind=kind, addend=add, symbol=sym or section,
                           section=section, data=blob))
    eh = data[names['.eh_frame']]
    offset, = [o for o, info, add in struct.iter_unpack('<QQq', data[names['.rela.eh_frame']])
               if syms[info >> 32][2] == idx and not add and info & 0xffffffff == 2]
    length, ptr = struct.unpack_from('<II', eh, offset-8)
    cie = offset-4-ptr
    sizes = [len(data[names[r['section']]]) for r in fields if r['kind'] == 4]
    return name, data[idx], fields, eh[offset-8:offset-4+length], eh[cie:cie+24], sizes


def main():
    assert __debug__
    image = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    frame = fs.range_of(VA)
    assert frame['start'] == VA and frame['end'] == VA+SIZE
    assert target.callers(img, fs, VA) == [PARENT]
    site, = [a for a, dst in calls(img, fs, PARENT) if dst == VA]
    assert site == 0x3c1d111
    assert img.read(site-10, 10) == bytes.fromhex('488db3780100004889e7')
    print('FDE', hex(frame['fde']), hex(VA), hex(VA+SIZE), 'caller', hex(PARENT), hex(site))
    tools = pretty.image_tools(image)
    pretty.CALLS = CALLS
    pretty.GOT['Error6syntax'] = 0x5c54800
    starts = set(CALLS.values()) | {0x5c54800, 0x1680e60}
    for addr in starts:
        assert fs.range_of(addr)['start'] == addr
    # Cross-check the separately reconstructed signed destination.
    probe = HERE.parent / 'RE-002-node115-json-vec-integers-link'
    table = json.loads((probe/'linked-comparison.json').read_bytes())
    assert table['target_sha256'] == target.SHA256
    writer, = [r for r in table['records'] if r['start'] == CALLS['serialize_i64']]
    assert '9write_i64' in writer['source_symbol'] and writer['length'] == 474
    start, off = writer['start'], writer['offset']
    assert fs.range_of(start)['end'] == start + 474
    signed = img.read(start, 474)
    assert pretty.sha(signed) == writer['sha256']
    assert (probe/'linked-code.bin').read_bytes()[off:off+474] == signed
    assert img.read(0x41d5391, 7) == bytes.fromhex('48f7d9480f48ce')
    print('signed writer', hex(start), '474 bytes equal to prior linked probe', writer['sha256'])
    unit = dict(start=VA, length=SIZE)
    name, body, rels, obj, cie, sizes = extract('a')
    assert (name, body, rels, obj, cie, sizes) == extract('b')
    raw, result, bound = pretty.check_window(tools, starts, unit, body, pretty.fields_of(rels))
    assert [f['symbol_va'] for f in bound] == DEST
    assert calls(img, fs, VA) == [(VA+r['offset']-1, r['symbol_va']) for r in bound if r['kind'] == 4]
    placed = bytearray(body)
    for r, f in zip(rels, bound, strict=True):
        f['symbol'] = r['symbol']
        off = f['offset']
        struct.pack_into('<i', placed, off, f['symbol_va']-VA-off-4)
        print(hex(off), f['label'], hex(f['symbol_va']))
    assert placed == raw
    fde = frame['fde']
    linked = img.read(fde, len(obj))
    assert obj[:4] == linked[:4] and obj[8:12] == bytes(4) and obj[12:] == linked[12:]
    assert cie == img.read(fde+4-int.from_bytes(linked[4:8], 'little'), 24)
    print('two builds agree, raw', result['raw_equal_bytes'], '/', SIZE, 'placed', SIZE,
          'CIE and CFI equal, low-bit changes rejected', SIZE)
    _, other, changed, *_ = extract('wrong')
    assert other == body and changed[0]['data'] == b'Total_fees_collected'
    try:
        pretty.validate(tools, starts, unit, raw, other, pretty.fields_of(changed))
    except ValueError as error:
        assert 'data destination' in str(error)
        print('capitalized key rejected despite equal code')
    else:
        raise AssertionError('wrong key accepted')
    targets = [fs.range_of(addr)['end']-addr for addr in CALLS.values()]
    print('callee sizes object', sizes, 'target', targets)
    rec = dict(start=VA, end=VA+SIZE, frame=frame, parent=PARENT, site=site, symbol=name,
               source_offset=0, target_hex=raw.hex(), target_body_sha256=pretty.sha(raw),
               source_body_sha256=pretty.sha(body), relocations=bound, result=result,
               object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex(),
               signed_writer_sha256=writer['sha256'], callee_sizes=dict(compiled=sizes, target=targets))
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'total.rs').read_bytes()),
               records=[rec])
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
