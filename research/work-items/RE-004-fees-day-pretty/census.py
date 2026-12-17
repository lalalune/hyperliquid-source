"""RE-004 #3913. Rebuild the fee day pretty serializers and their map entries."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-004-node115-stake-discount-json-pretty')]
import fees_credit_distribution_115 as target
import verify as pretty

WINDOW_PREFIX = 'node115-fees-day-pretty-'
UNITS = [
    (0x5078020, 169, 'serialize_entry', 'FeeRateMap entry', [0x258e860, 0x4667920]),
    (0x50793a0, 229, 'serialize_entry', 'Option<DayRates> entry', [0x259a340, 0x465f420]),
    (0x5497eb0, 821, 'DayRates', 'DayRates', [0x28b6160]),
    (0x5499f70, 1207, 'DayParent', 'DayParent', []),
]
CALLS = dict(serialize_key=0x510d230, serialize_rates=0x543c650, DayRates=0x5497eb0,
             do_reserve_and_handle=0x5963a10)
PARENTS = {
    0x5078020: [0x5496540, 0x5496d10, 0x5497eb0, 0x5499f70],
    0x50793a0: [0x5499f70],
    0x5497eb0: [0x50793a0],
    0x5499f70: [0x5070190],
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    windows = []
    for i, (r, (va, size, typ, label, _)) in enumerate(zip(records, UNITS, strict=True)):
        assert r['start'] == va and r['end'] == va + size
        entry = typ == 'serialize_entry'
        assert entry == (r['compiled'] == size)
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), target='node115', component='fees',
            dependency='vendored-crates' if entry else None,
            label=('serde_core 1.0.229 ' if entry else '') + 'fees pretty JSON ' + label,
            start=va, end=va + size, target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO ' + typ,
            boundary_basis='Complete .text FDE and post-LTO STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['source_offset'],
                        length=r['compiled'], body_sha256=r['source_body_sha256']),
            evidence=evidence, comparison_mode=None if entry else 'extent-mismatch',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations']) if entry else None))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    out = {}
    for obj in sorted((ROOT / 'work/fees-day-pretty' / run).glob('daily.daily.*.rcgu.o')):
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for sym, kind, idx, value, size in syms:
            if kind != 2 or not size:
                continue
            rels = []
            rela = names.get('.rela' + secs[idx]['name'])
            for off, info, add in struct.iter_unpack('<QQq', data[rela] if rela else b''):
                name, _, sec, pos, n = syms[info >> 32]
                if not name:
                    name = secs[sec]['name']
                blob = data[sec][pos:pos+n] if n and info & 0xffffffff == 2 else b''
                rels.append(dict(offset=off-value, kind=info & 0xffffffff, addend=add,
                                 symbol=name, section=secs[sec]['name'], data=blob))
            frames = []
            eh = data[names['.eh_frame']]
            for off, info, add in struct.iter_unpack('<QQq', data[names['.rela.eh_frame']]):
                if syms[info >> 32][2] == idx and add == value:
                    assert info & 0xffffffff == 2
                    length, ptr = struct.unpack_from('<II', eh, off-8)
                    cie = off-4-ptr
                    frames.append((eh[off-8:off-4+length], eh[cie:cie+24]))
            assert sym not in out
            out[sym] = data[idx][value:value+size], rels, frames
    return out


def calls(img, fs, va):
    raw = img.read(va, fs.range_of(va)['end']-va)
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(dis.disasm(raw, va))
    assert sum(i.size for i in ins) == len(raw)
    return [(i.address, i.address+5+struct.unpack_from('<i', i.bytes, 1)[0])
            for i in ins if i.mnemonic == 'call' and i.bytes[0] == 0xe8]


def keys(img, va, raw):
    # Only lea rsi,[rip + disp32] for the single-byte keys, before each field.
    table = {
        0x5497eb0: [(0x928f88, 'b'), (0x928f87, 'n'), (0x928f77, 'e')],
        0x5499f70: [(0x928f85, 'r'), (0x928f88, 'b'), (0x929552, 't'), (0x929557, 's')],
    }
    rows = []
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for i in dis.disasm(raw, va):
        if i.bytes[:3] == bytes.fromhex('488d35'):
            addr = i.address + 7 + struct.unpack_from('<i', i.bytes, 3)[0]
            rows.append((i.address, addr, img.read(addr, 1).decode('ascii')))
    assert [(addr, key) for _, addr, key in rows] == table[va]
    return rows


def main():
    assert __debug__
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    pretty.CALLS = CALLS
    starts = set(CALLS.values()) | {0x1680e60}
    for dest in starts:
        assert fs.range_of(dest)['start'] == dest
    a, b = objects('a'), objects('b')
    records, bodies, entries = [], b'', {}
    for va, size, typ, label, twins in UNITS:
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+size
        symbol, = [s for s in a if typ in s and
                   (len(a[s][0]) == size if typ == 'serialize_entry' else '9serialize' in s)]
        body, rels, frames = a[symbol]
        assert a[symbol] == b[symbol]
        dst = img.read(va, size)
        parents = target.callers(img, fs, va)
        assert parents == PARENTS[va], [hex(x) for x in parents]
        sites = [[p, site] for p in parents for site, d in calls(img, fs, p) if d == va]
        assert sorted(set(p for p, _ in sites)) == parents
        rec = dict(start=va, end=va+size, frame=frame, target_hex=dst.hex(), symbol=symbol,
                   compiled=len(body), source_offset=len(bodies), xrefs=sites, direct=calls(img, fs, va),
                   source_body_sha256=pretty.sha(body), target_body_sha256=pretty.sha(dst))
        bodies += body
        print(hex(va), label, len(body), 'vs', size, 'two builds agree, calls from',
              ', '.join(hex(site) for _, site in sites))
        if typ == 'serialize_entry':
            entries[symbol] = va
            fields = pretty.fields_of(rels)
            assert all(f['addend'] == -4 and body[f['offset']:f['offset']+4] == bytes(4)
                       for f in fields)
            unit = dict(start=va, length=size, twins=twins)
            _, result, bound = pretty.check_window(tools, starts, unit, body, fields)
            placed = bytearray(body)
            for r, f in zip(rels, bound, strict=True):
                f['symbol'] = r['symbol'].split('.llvm.')[0]
                off = f['offset']
                struct.pack_into('<i', placed, off, f['symbol_va']-va-off-4)
                if f['kind'] == 2:
                    assert f['symbol_va'] == {'location': 0x64a1eb8, 'data': 0x91c251}[f['label']]
                if f['kind'] == 9:
                    assert f['symbol_va'] == 0x64df730
                if f['label'] in ('DayRates', 'serialize_rates'):
                    rec['value_writer'] = dict(symbol=r['symbol'], compiled=len(a[r['symbol']][0]),
                                               target=fs.range_of(f['symbol_va']))
            assert placed == dst
            (obj, cie), = frames
            fde = frame['fde']
            linked = img.read(fde, len(obj))
            assert obj[:4] == linked[:4] and obj[8:12] == bytes(4) and obj[12:] == linked[12:]
            assert cie == img.read(fde+4-int.from_bytes(linked[4:8], 'little'), 24)
            rec.update(result=result, relocations=bound, object_fde=obj.hex(), target_fde=linked.hex(),
                       cie=cie.hex())
            print(result['raw_equal_bytes'], 'raw bytes equal,', len(bound), 'fields bound, CIE/CFI equal,',
                  size, 'low-bit changes rejected')
            pretty.twin_report(tools, {t: fs.range_of(t)['end'] for t in twins}, unit, bound)
        else:
            rec['keys'] = keys(img, va, dst)
            print('field keys', ''.join(k for _, _, k in rec['keys']))
            refs = [entries[r['symbol']] for r in rels if r['symbol'] in entries]
            assert refs == [d for _, d in rec['direct'] if d in entries.values()]
            rec['object_fields'] = [dict(offset=r['offset'], kind=r['kind'], addend=r['addend'],
                                         symbol=r['symbol'].split('.llvm.')[0], data=r['data'].hex())
                                    for r in rels]
            print('extent mismatch, no masks, entry calls', [hex(x) for x in refs])
        records.append(rec)
    assert img.read(0x50793de, 7) == bytes.fromhex('41837e40007416')
    assert img.read(0x5079412, 7) == bytes.fromhex('c704306e756c6c')
    assert records[1]['value_writer']['symbol'] == records[2]['symbol']
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'daily.rs').read_bytes()),
               records=records)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
