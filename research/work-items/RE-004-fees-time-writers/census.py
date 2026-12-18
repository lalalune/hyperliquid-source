"""Static comparison of the two referral timestamp serializers in node #115."""
from pathlib import Path
import json
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-004-node115-fee-day-parent-owned-rmp')]
import fees_credit_distribution_115 as target
import verify as rmp

WINDOW_PREFIX = 'node115-fees-time-writers-'
UNITS = [
    dict(start=0x3c1f100, length=338, writer='owned Vec', offsets=[71,117,194,213,282,321],
         calls=dict(write_map_len=0x3d4f9a0, write_array_len=0x3d50540, emit=0x419a5c0,
                    do_reserve_and_handle=0x43bd910)),
    dict(start=0x3c1f260, length=273, writer='borrowed Vec', offsets=[71,113,147,160,173,192],
         calls=dict(write_map_len=0x3d4f6d0, write_array_len=0x3d50270, write_str=0x41c6110,
                    emit=0x41a0380)),
]
DATA = {b't'.hex(): 0x7b9b60, b'Time'.hex(): 0x459f78}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix + '/census.json', prefix + '/bodies.bin'
    windows = []
    for i, (r, u) in enumerate(zip(records, UNITS, strict=True)):
        assert r['start'] == u['start'] and r['end'] == u['start'] + u['length']
        windows.append(dict(
            id=WINDOW_PREFIX + format(r['start'], 'x'), target='node115', component='fees',
            label='Referral timestamp MessagePack serializer into ' + u['writer'],
            start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO first-party fees serializer',
            boundary_basis='Complete .text FDE and post-LTO Timed::serialize STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['source_offset'],
                        length=u['length'], body_sha256=r['source_body_sha256']),
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def unwind(obj, name):
    with obj.open('rb') as fp:
        elf = ELFFile(fp)
        syms = elf.get_section_by_name('.symtab')
        data = elf.get_section_by_name('.eh_frame').data()
        for rel in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
            idx = syms.get_symbol(rel['r_info_sym'])['st_shndx']
            if not isinstance(idx, int) or elf.get_section(idx).name != '.text.' + name:
                continue
            assert rel['r_info_type'] == 2 and rel['r_addend'] == 0
            start = rel['r_offset'] - 8
            size, ptr = struct.unpack_from('<II', data, start)
            cie = start + 4 - ptr
            yield data[start:start+size+4], data[cie:cie+24]


def extract(build, unit):
    directory = ROOT / f'work/fees-time/{build}/out/release/deps'
    objects = sorted(directory.glob('*.hl_node115_stake_rmp.*.rcgu.o'))
    obj, fn = next_unique((o, f) for o in objects for f in rmp.functions(o.read_bytes(), 'Timed')
                          if len(f['body']) == unit['length'])
    body = fn['body']
    fields = []
    for rel in fn['relocations']:
        off = rel['offset']
        assert body[off:off+4] == bytes(4) and rel['addend'] == -4
        field = dict(offset=off, width=4, kind=rel['kind'], addend=-4, symbol=rel['symbol'])
        if rel['kind'] == 2:
            key = rel['symbol_bytes'].hex()
            assert key in DATA
            field.update(label='data', data_hex=key)
        else:
            assert rel['kind'] == 4 and body[off-1] == 0xe8
            label, = [name for name in unit['calls'] if name in rel['symbol']]
            field.update(label=label)
        fields.append(field)
    assert [r['offset'] for r in fields] == unit['offsets']
    frame, cie = next_unique(unwind(obj, fn['symbol']))
    return body, fn['symbol'], fields, frame, cie


def next_unique(items):
    item, = items
    return item


SLOTS = {
    0x64df6f0: 0x1680500, 0x64df498: 0x141e264, 0x64df580: 0x635a790, 0x64df588: 0x635a7a0,
    0x64df590: 0x63577f0, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
    0x64e1158: 0x1628bc0, 0x64e1160: 0x162a760, 0x64df6a0: 0x1680c30,
}


def dst_char(raw):
    # mov esi, 'T' followed by call [rax+0x20].
    return raw.count(bytes.fromhex('be54000000ff5020')) == 1


def format_table(elf, syms, rel, img, following):
    """The String fmt::Write vtable passed to the date and time formatters."""
    table = syms.get_symbol(rel['r_info_sym'])
    sec = elf.get_section(table['st_shndx'])
    va = 0x64820f8
    raw = sec.data()
    assert raw == img.read(va, 48) == struct.pack('<6Q', 0, 24, 8, 0, 0, 0)
    slots = [(0, 'drop_in_place', 0x41c6fd0), (24, 'write_str', 0x41259e0),
             (32, 'write_char', 0x41258d0), (40, 'write_fmt', 0x44dcd70)]
    rows = []
    for link, (offset, label, dest) in zip(elf.get_section_by_name('.rela'+sec.name).iter_relocations(),
                                            slots, strict=True):
        name = syms.get_symbol(link['r_info_sym']).name
        assert link['r_offset'] == offset and link['r_info_type'] == 1 and link['r_addend'] == 0
        assert img.relative(va+offset) == dest and label in name
        assert following.setdefault(name, dest) == dest
        rows.append(dict(offset=offset, symbol=name, destination=dest))
    return dict(address=va, raw_hex=raw.hex(), pointers=rows)


def check_memcpy():
    with (ROOT / target.BINARY).open('rb') as fp:
        elf = ELFFile(fp)
        rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_offset'] == 0x64df508]
        assert rel['r_info_type'] == 6 and rel['r_addend'] == 0
        assert elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == 'memcpy'


def helpers(build, refs, img, fs):
    # Follow the actual object references through both emit wrappers, including
    # the extension fallback. Two symbols can lead to the same linked body.
    directory = ROOT / f'work/fees-time/{build}/out/release/deps'
    objects = sorted(directory.glob('*.hl_node115_stake_rmp.*.rcgu.o'))
    bindings = {
        0x41c6fd0: [0x64df4a0], 0x41259e0: [0x64df508, 0x43bd910],
        0x41258d0: [0x43bd910], 0x44dcd70: [0x648c4f0, 0x64df6f0],
        0x43bd910: [0x64df498, 0x43bd550, 0x64df498],
        0x43bd550: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
    }
    for va, field in [(0x41b0a80, 0x41c6110), (0x41b0e20, 0x41c6610), (0x41b0d00, 0x7c65df)]:
        bindings[va] = [0x64820f8, 0x64e1158, 0x64e1160, field, 0x64df4a0, 0x7c66c0,
                        0x6482260, 0x6482128, 0x64df6a0, 0x64df4a0, 0x63f0a50]
    out = {}
    pending = dict(refs)
    while pending:
        following = {}
        for obj in objects:
            with obj.open('rb') as fp:
                elf = ELFFile(fp)
                syms = elf.get_section_by_name('.symtab')
                for sym in syms.iter_symbols():
                    if sym.name not in pending or not sym['st_size']:
                        continue
                    va = pending[sym.name]
                    sec = elf.get_section(sym['st_shndx'])
                    raw = sec.data()
                    assert len(raw) == sym['st_size'] and sym['st_value'] == 0 and sym.name not in out
                    frame = fs.range_of(va)
                    assert frame['start'] == va
                    row = dict(frame=frame, compiled=len(raw), target=frame['end']-va,
                               object_sha256=rmp.sha(raw))
                    out[sym.name] = row
                    rels = list(elf.get_section_by_name('.rela'+sec.name).iter_relocations())
                    names = [syms.get_symbol(rel['r_info_sym']).name for rel in rels]
                    if va in (0x419a5c0, 0x41a0380):
                        calls = [n for n in names if 'collect_str' in n]
                        branch = 0x41b0e20 if va == 0x419a5c0 else 0x41b0a80
                        assert img.read(va+16,10) == b'\x48\xb8_ExtStru'
                        assert img.read(va+33,7) == bytes.fromhex('4881f163740000')
                        assert img.read(va+132,7) == b'\x48\x8d\x05'+struct.pack('<i',0x7c65df-va-139)
                        for name, dest, off in zip(calls, [branch,0x41b0d00], [65,113], strict=True):
                            assert img.read(va+off,5) == b'\xe8'+struct.pack('<i',dest-va-off-5)
                            assert following.setdefault(name,dest) == dest
                        row['collect_str'] = calls
                    if va not in bindings:
                        assert len(raw) != row['target']
                        continue
                    assert len(raw) == row['target']
                    placed = bytearray(raw)
                    rows = []
                    for rel, name, dest in zip(rels, names, bindings[va], strict=True):
                        off = rel['r_offset']
                        kind = rel['r_info_type']
                        assert rel['r_addend'] == -4 and raw[off:off+4] == bytes(4) and kind in (2,4,9)
                        struct.pack_into('<i', placed, off, dest-va-off-4)
                        rows.append(dict(offset=off, kind=kind, symbol=name, destination=dest))
                        if dest == 0x64820f8:
                            row['formatter'] = format_table(elf, syms, rel, img, following)
                            assert dst_char(raw) and dst_char(img.read(va, len(raw)))
                        if dest == 0x43bd910:
                            assert refs[name] == dest
                        if dest == 0x64df508:
                            assert kind == 9 and name == 'memcpy'
                            rows[-1]['import'] = name
                        elif kind == 9:
                            assert img.relative(dest) == SLOTS[dest]
                            rows[-1]['resolved'] = SLOTS[dest]
                        if dest == 0x43bd550:
                            assert 'finish_grow' in name
                            following[name] = dest
                        if dest == 0x41c6110:
                            assert refs[name] == dest
                    dst = img.read(va, len(raw))
                    assert placed == dst, hex(va)
                    row.update(fields=rows, object_hex=raw.hex(), target_hex=dst.hex(),
                               raw_equal=sum(a == b for a,b in zip(raw,dst)))
        assert pending.keys() <= out.keys(), pending.keys() - out.keys()
        pending = following
    return out


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    assert img.read(0x7b9cba, 15) == b'referrer_states'
    assert img.read(0x3c1450c, 12) == bytes.fromhex('488d35a757bafcba0f000000')
    assert img.read(0x3c1ff2b, 3) == bytes.fromhex("488d35")
    key = 0x3c1ff32 + struct.unpack('<i', img.read(0x3c1ff2e,4))[0]
    assert img.read(key,1) == b's'
    print('referrer_states at 0x7b9cba, key s at', hex(key))
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = []
    for caller, dest in [(0x3c13960,0x414f2d0), (0x414f2d0,0x3c1fd80), (0x3c1fd80,0x4191f60),
                         (0x4191f60,0x3c1f260), (0x4191f60,0x41bcd10), (0x41bcd10,0x3c1f100)]:
        frame = fs.range_of(caller)
        assert frame['start'] == caller
        raw = img.read(caller, frame['end']-caller)
        site, = [i.address for i in dis.disasm(raw, caller)
                 if i.mnemonic == 'call' and i.bytes[:1] == b'\xe8'
                 and i.address + 5 + struct.unpack_from('<i', i.bytes, 1)[0] == dest]
        parents = target.callers(img, fs, dest)
        assert parents == ([0x4164080,caller] if dest == 0x41bcd10 else [caller])
        edges.append(dict(caller=frame, site=site, target=dest, direct_parents=parents))
        print(hex(caller), hex(site), '->', hex(dest))
    records, bodies, refs = [], b'', {}
    for unit in UNITS:
        addr, size = unit['start'], unit['length']
        frame = fs.range_of(addr)
        assert frame['start'] == addr and frame['end'] == addr+size
        body, symbol, fields, obj, cie = extract('a', unit)
        assert (body, symbol, fields, obj, cie) == extract('b', unit)
        ends = {}
        for va in unit['calls'].values():
            info = fs.range_of(va)
            assert info['start'] == va
            ends[va] = info['end']
        dst, result, bound = rmp.check_window(img.read, ends, dict(unit, data=DATA), body, fields)
        placed = bytearray(body)
        for r in bound:
            if r['kind'] == 2:
                assert r['symbol_va'] == DATA[r['data_hex']]
            else:
                assert refs.setdefault(r['symbol'], r['symbol_va']) == r['symbol_va']
            struct.pack_into('<i', placed, r['offset'], r['symbol_va']-addr-r['offset']-4)
        assert placed == dst
        fde = frame['fde']
        linked = img.read(fde, len(obj))
        assert obj[:4] == linked[:4] and obj[8:12] == bytes(4) and obj[12:] == linked[12:]
        assert cie == img.read(fde+4-int.from_bytes(linked[4:8], 'little'), 24)
        print(hex(addr), unit['writer'], 'two builds agree,', result['raw_equal_bytes'], 'of', size,
              'raw, six fields bound,', size, 'low-bit changes rejected')
        print(hex(fde), len(obj), 'FDE bytes equal outside CIE and initial PC references, CIE equal')
        records.append(dict(start=addr, end=addr+size, frame=frame, target_hex=dst.hex(),
                            target_body_sha256=rmp.sha(dst), source_body_sha256=rmp.sha(body),
                            source_offset=len(bodies), symbol=symbol, relocations=bound, result=result,
                            object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex()))
        bodies += body
    callees = helpers('a', refs, img, fs)
    assert callees == helpers('b', refs, img, fs)
    assert img.read(0x7c65df,14) == b'expected tuple'
    assert {r['destination'] for row in callees.values() for r in row.get('fields', [])
            if r['kind'] == 9} == SLOTS.keys() | {0x64df508}
    check_memcpy()
    print('Ten RELATIVE GOT slots and one GLOB_DAT memcpy import resolved')
    print('String fmt::Write table at 0x64820f8, +32 -> 0x41258d0, writes T')
    seen = {}
    for row in callees.values():
        va = row['frame']['start']
        if va in seen:
            assert va == 0x41b0d00 and seen[va]['object_hex'] == row['object_hex']
            print('0x41b0d00 shared extension branch counted once')
            continue
        seen[va] = row
        print(hex(row['frame']['start']), row['compiled'], 'vs', row['target'],
              'bytes, raw equal', row.get('raw_equal', 'uncompared'))
    doc = dict(target_sha256=target.SHA256, callees=callees, records=records, chain=edges)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data


if __name__ == '__main__':
    main()
