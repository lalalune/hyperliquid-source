'''RE-004: node #115 fee rmp-serde serializers: Quad, BuySell and Flags into an owned Vec<u8>, and the
borrowed-writer Flags serializer (four windows).

Default mode replays rebuilt.bin/records.json against the pinned #115 image (no build).
--build rebuilds harness/ (cargo --offline --locked, ThinLTO save-temps), requires the fresh objects
to reproduce rebuilt.hex and the relocation lists, and runs the negative control (borrowed writer).
--write regenerates rebuilt.hex/rebuilt.bin/records.json from a fresh build. No target execution.
'''
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MAP_LEN, ARR_LEN, UINT, SINT = 'write_map_len', 'write_array_len', 'write_uint', 'write_sint'
GROW, TO_U8, FINISH, WSTR = 'do_reserve_and_handle', 'to_u8', 'finish_grow', 'write_str'
CALLEES = [MAP_LEN, ARR_LEN, UINT, SINT, GROW, TO_U8, FINISH, WSTR]
OWNED_CALLS = {MAP_LEN: 0x57CDFD0, ARR_LEN: 0x57CEE80, UINT: 0x57CFD20, SINT: 0x4E38270, GROW: 0x5963A10, TO_U8: 0x57D0B20}
UNITS = [
    dict(id='node115-fees-skip-zero-quad-owned-rmp-547aa70', type='Quad', start=0x547AA70, length=863,
         calls=OWNED_CALLS, data={}, twins=[0x2BAE250, 0x3BEFD50]),
    dict(id='node115-fees-skip-zero-pair-owned-rmp-548e970', type='BuySell', start=0x548E970, length=477,
         calls=OWNED_CALLS, data={}, twins=[0x2BB4540, 0x3692960]),
    dict(id='node115-fees-flags-rmp-549fb90', type='Flags', start=0x549FB90, length=640,
         calls={MAP_LEN: 0x57CE100, ARR_LEN: 0x57CEBA0, WSTR: 0x57CF860, TO_U8: 0x57D0B20, GROW: 0x5963A10,
                FINISH: 0x5963650},
         data={'72': 0x928F85, '62': 0x928F88}, twins=[0x2BC5410, 0x44A1FC0]),
    dict(id='node115-fees-flags-owned-rmp-54a00e0', type='Flags', start=0x54A00E0, length=566,
         calls=OWNED_CALLS, data={}, twins=[0x2BC5690, 0x44A1D80]),
]
CALL_SIZE = dict(do_reserve_and_handle=142)
OWNED = '''    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).unwrap();
    s.into_inner()'''
BORROWED = '''    let mut buf = Vec::new();
    v.serialize(&mut rmp_serde::Serializer::new(&mut buf).with_struct_map()).unwrap();
    buf'''
NEGATIVES = [
    ('borrowed-writer', [(OWNED, BORROWED)], (0x547AA70, 0x548E970, 0x54A00E0)),
    ('plain-bool-flags', [('pub r: Flag,', 'pub r: bool,'), ('pub b: Flag,', 'pub b: bool,'),
                          ('fn flag_off(x: &Flag) -> bool {\n        !x.0', 'fn flag_off(x: &bool) -> bool {\n        !*x'),
                          ('vip::Flags { r: vip::Flag(true), b: vip::Flag(false) }', 'vip::Flags { r: true, b: false }')],
     (0x549FB90, 0x54A00E0)),
]
PC32, PLT32 = 2, 4
GT = chr(36) + 'GT' + chr(36)


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(blob):
    return sha256(blob).hexdigest()


def cargo_objects(harness, out):
    env = dict(os.environ)
    env['CARGO_TARGET_DIR'] = str(out)
    env['RUSTFLAGS'] = '-C save-temps'
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked'],
                   cwd=harness, env=env, check=True, capture_output=True)
    objs = sorted((out / 'release/deps').glob('hl_node115_stake_rmp-*.hl_node115_stake_rmp.*-cgu.*.rcgu.o'))
    require(objs, 'no ThinLTO codegen objects')
    return objs


def functions(obj, typ):
    secs = sections(obj)
    data = [obj[s['offset']:s['offset'] + s['size']] if s['type'] != 8 else b'' for s in secs]
    byname = dict((s['name'], i) for i, s in enumerate(secs))
    symtab = data[byname['.symtab']]
    strtab = data[byname['.strtab']]
    syms = []
    for n, info, _o, idx, value, size in struct.iter_unpack('<IBBHQQ', symtab):
        syms.append((strtab[n:strtab.index(0, n)].decode(), info & 15, idx, value, size))
    out = []
    for name, kind, idx, value, size in syms:
        if kind != 2 or '..' + typ + GT not in name or '9serialize' not in name:
            continue
        body = data[idx][value:value + size]
        rela = byname.get('.rela' + secs[idx]['name'])
        relocs = []
        if rela is not None:
            for off, info, addend in struct.iter_unpack('<QQq', data[rela]):
                if not value <= off < value + size:
                    continue
                sname, skind, sidx, svalue, _ = syms[info >> 32]
                target = None
                if skind != 2 and sidx < len(secs) and secs[sidx]['type'] != 8:
                    target = data[sidx][svalue:svalue + 32]
                relocs.append(dict(offset=off - value, kind=info & 0xffffffff, addend=addend,
                                   symbol=sname, symbol_bytes=target))
        out.append(dict(symbol=name, body=body, relocations=relocs))
    return out


def symbol_sizes(objs, names):
    sizes = dict()
    for o in objs:
        obj = o.read_bytes()
        secs = sections(obj)
        byname = dict((x['name'], i) for i, x in enumerate(secs))
        sym, st = secs[byname['.symtab']], secs[byname['.strtab']]
        strtab = obj[st['offset']:st['offset'] + st['size']]
        for n, info, _o, idx, _v, size in struct.iter_unpack('<IBBHQQ', obj[sym['offset']:sym['offset'] + sym['size']]):
            name = strtab[n:strtab.index(0, n)].decode()
            if name in names and info & 15 == 2 and idx:
                sizes[name] = size
    return sizes


def pick(objs, unit):
    hits = dict()
    for o in objs:
        for f in functions(o.read_bytes(), unit['type']):
            if len(f['body']) == unit['length']:
                hits.setdefault(f['body'], f)
    require(len(hits) == 1, 'expected one ' + str(unit['length']) + ' B ' + unit['type'] + ' serializer, got ' + str(len(hits)))
    return list(hits.values())[0]


def fields_of(relocs):
    rows = []
    for r in relocs:
        require(r['kind'] in (PC32, PLT32), 'unexpected relocation kind')
        if r['kind'] == PLT32:
            require(r['addend'] == -4, 'call addend')
            label, = [c for c in CALLEES if c in r['symbol']]
            rows.append(dict(offset=r['offset'], width=4, kind=PLT32, addend=-4, label=label))
        else:
            text = r['symbol_bytes']
            require(text, 'data relocation without bytes')
            rows.append(dict(offset=r['offset'], width=4, kind=PC32, addend=r['addend'], label='data',
                             data_hex=text.hex()))
    return rows


def image_reader(image):
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s['flags'] & 2 and s['type'] != 8
              and s['address'] <= va and va + length <= s['address'] + s['size']]
        o = s['offset'] + va - s['address']
        return image[o:o + length]
    return read


def validate(read, starts, unit, target, body, fields):
    start = unit['start']
    result = compare(body, target, [dict(offset=f['offset'], width=4, kind=f['kind'], addend=f['addend'],
                                         label=f['label']) for f in fields])
    require(result['relocation_qualified'], 'non-relocation difference at ' + hex(start))
    bound = []
    dest = dict()
    for f in fields:
        disp = struct.unpack_from('<i', target, f['offset'])[0]
        va = start + f['offset'] + disp - f['addend']
        if f['kind'] == PC32:
            want = bytes.fromhex(f['data_hex'])
            require(read(va, len(want)) == want, 'data destination at +' + hex(f['offset']))
            if len(want) < 4:
                require(unit['data'].get(f['data_hex']) == va, 'short constant not at its pinned VA')
        else:
            require(dest.setdefault(f['label'], va) == va, 'one callee, two destinations')
            require(va in starts and va == unit['calls'][f['label']], 'call destination ' + f['label'])
        row = dict(f)
        row['symbol_va'] = va
        bound.append(row)
    return result, bound


def check_window(read, starts, unit, body, fields):
    start, length = unit['start'], unit['length']
    target = read(start, length)
    result, bound = validate(read, starts, unit, target, body, fields)
    for i in range(length):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(read, starts, unit, bytes(changed), body, fields)
        except ValueError:
            continue
        raise ValueError('undetected change at +' + str(i) + ' in ' + hex(start))
    return target, result, bound


def twin_report(read, ends, unit, bound):
    '''Same-size copies elsewhere relocation-match the rebuilt body, but their calls land on other
    function copies (different call destinations), so under audit rule h they are not credited.'''
    calls = dict((b['offset'], b['symbol_va']) for b in bound if b['kind'] == PLT32)
    for twin in unit['twins']:
        require(ends.get(twin) == twin + unit['length'], 'twin FDE extent ' + hex(twin))
        a, t = read(unit['start'], unit['length']), read(twin, unit['length'])
        moved = set()
        for off, va in calls.items():
            tva = twin + off + 4 + struct.unpack_from('<i', t, off)[0]
            moved.add((hex(va), ends[va] - va, hex(tva), ends[tva] - tva))
        moved = sorted(moved)
        require(any(m[0] != m[2] for m in moved), 'twin call destinations equal: reconsider crediting')
        print('  twin', hex(twin), 'raw-equal', sum(x == y for x, y in zip(a, t)), 'of', unit['length'],
              'callees canonical->twin',
              ', '.join(m[0] + ' ' + str(m[1]) + ' B -> ' + m[2] + ' ' + str(m[3]) + ' B' for m in moved),
              '; not credited (rule h)')


def build_records():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        objs_a = cargo_objects(HERE / 'harness', tmp / 'a')
        objs_b = cargo_objects(HERE / 'harness', tmp / 'b')
        built = []
        for unit in UNITS:
            f, g = pick(objs_a, unit), pick(objs_b, unit)
            require(f['body'] == g['body'], 'two builds differ for ' + unit['type'])
            built.append(f)
        callees = set(r['symbol'] for f in built for r in f['relocations'] if r['kind'] == PLT32)
        for name, size in sorted(symbol_sizes(objs_a, callees).items()):
            label, = [c for c in CALLEES if c in name]
            print('rebuilt callee', label, size, 'B')
        neg_sizes = dict()
        neg_bodies = dict()
        for name, swaps, scope in NEGATIVES:
            neg = tmp / name
            shutil.copytree(HERE / 'harness', neg)
            main = neg / 'src/main.rs'
            text = main.read_text()
            for a, b in swaps:
                require(text.count(a) == 1, 'negative marker ' + a[:40])
                text = text.replace(a, b)
            main.write_text(text)
            objs_n = cargo_objects(neg, tmp / (name + '-t'))
            for unit in UNITS:
                nf = [x for o in objs_n for x in functions(o.read_bytes(), unit['type'])]
                neg_sizes[name + ':' + unit['type']] = sorted(set(len(x['body']) for x in nf))
                for x in nf:
                    neg_bodies.setdefault(x['body'], set()).add(scope)
        return built, neg_sizes, neg_bodies


def main():
    mode = sys.argv[1:]
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == SHA, 'expected pinned #115')
    read = image_reader(image)
    _, frames, _ = fde_extents(image)
    starts = set(x['start'] for x in frames)
    ends = dict((x['start'], x['end']) for x in frames)
    for label, va in sorted(set((k, v) for u in UNITS for k, v in u['calls'].items())):
        print('#115 callee', label, hex(va), ends[va] - va, 'B')
    for label, size in CALL_SIZE.items():
        require(all(ends[u['calls'][label]] - u['calls'][label] == size for u in UNITS), 'callee FDE size ' + label)
    for unit in UNITS:
        frame, = [x for x in frames if x['start'] == unit['start']]
        require(frame['end'] - frame['start'] == unit['length'] and frame['section'] == '.text', 'FDE extent')
    hexes = (HERE / 'rebuilt.hex').read_text().split() if (HERE / 'rebuilt.hex').exists() else []
    if mode in (['--build'], ['--write']):
        built, neg_sizes, neg_bodies = build_records()
        bodies = [f['body'] for f in built]
        fieldss = [fields_of(f['relocations']) for f in built]
        for f in built:
            print('built', f['symbol'][-110:], len(f['body']), 'bytes')
        print('negative controls (A: borrowed &mut Vec writer in ser_rmp_owned; B: Flags fields as plain bool) serialize sizes:', neg_sizes)
        for unit, b in zip(UNITS, bodies):
            require(not any(unit['start'] in sc for sc in neg_bodies.get(b, ())),
                    'negative control reproduces the rebuilt body of ' + hex(unit['start']))
        if mode == ['--build']:
            require([b.hex() for b in bodies] == hexes, 'rebuilt.hex drift')
        negative = dict(change='A: ser_rmp_owned writes through a borrowed &mut Vec<u8>; B: Flags fields are plain bool instead of the Flag(bool) newtype',
                        sizes=neg_sizes)
    else:
        bodies = [bytes.fromhex(h) for h in hexes]
        old = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
        fieldss = [[dict((k, r[k]) for k in r if k != 'symbol_va') for r in rec['relocations']]
                   for rec in old['records']]
        negative = old['negative_control']
    records = []
    offset = 0
    for unit, body, fields in zip(UNITS, bodies, fieldss):
        require(len(body) == unit['length'], 'body length')
        target, result, bound = check_window(read, starts, unit, body, fields)
        print(unit['id'], hex(unit['start']),
              dict((k, result[k]) for k in ('bytes', 'raw_equal_bytes', 'relocation_qualified')),
              len(bound), 'relocations bound,', unit['length'], 'one-bit corruptions rejected')
        twin_report(read, ends, unit, bound)
        records.append(dict(id=unit['id'], type=unit['type'], start=unit['start'],
                            end=unit['start'] + unit['length'], source_offset=offset,
                            target_body_sha256=sha(target), source_body_sha256=sha(body),
                            relocations=bound, comparison=result))
        offset += unit['length']
    require(len(records) == len(UNITS), 'missing records')
    report = dict(target_sha256=SHA, harness='harness/src/main.rs',
                  harness_sha256=sha((HERE / 'harness/src/main.rs').read_bytes()),
                  toolchain='rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen objects via -C save-temps',
                  crates='serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0 (harness/Cargo.lock)',
                  rebuilt_bin='rebuilt.bin holds the bodies concatenated in record order (source_offset)',
                  negative_control=negative, records=records)
    out = json.dumps(report, indent=2) + '\n'
    if mode == ['--write']:
        (HERE / 'rebuilt.hex').write_text(''.join(b.hex() + '\n' for b in bodies))
        (HERE / 'rebuilt.bin').write_bytes(b''.join(bodies))
        (HERE / 'records.json').write_text(out)
    require((HERE / 'records.json').read_text() == out, 'records.json drift')
    require((HERE / 'rebuilt.bin').read_bytes() == b''.join(bodies), 'rebuilt.bin drift')
    total = sum(u['length'] for u in UNITS)
    print('RE-004 #115', SHA, len(UNITS), 'window(s),', total, 'bytes relocation-qualified')


if __name__ == '__main__':
    main()
