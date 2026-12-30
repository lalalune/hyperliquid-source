'''RE-004: node #115 staking discount tier serde_json PrettyFormatter serializers (two windows).

StakeDiscountTier {boms, discount: Frac} and StakeDiscountTiers {tiers: Vec<StakeDiscountTier>} serialized
with serde_json (1.0.145, raw_value feature) to_vec_pretty. The panic Locations the bodies reference must
name a serde_json/src/ser.rs path and carry the same line/column as this build's Locations.

Default mode replays rebuilt.bin/records.json against the pinned #115 image (no build).
--build rebuilds harness/ (cargo --offline --locked, ThinLTO save-temps), requires the fresh objects
to reproduce rebuilt.hex and the relocation lists, and runs the negative control (no raw_value feature).
--write regenerates rebuilt.hex/rebuilt.bin/records.json from a fresh build. No target execution.
'''
from hashlib import sha256
import json
import os
from pathlib import Path
import re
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
PC32, PLT32, GOTPCREL = 2, 4, 9
RELATIVE, GLOB_DAT = 8, 6
UNITS = [
    dict(id='node115-fees-stake-discount-tier-json-pretty-5497300', type='StakeDiscountTier', start=0x5497300,
         length=716, twins=[0x2765DB0]),
    dict(id='node115-fees-stake-discount-tiers-json-pretty-5497750', type='StakeDiscountTiers', start=0x5497750,
         length=518, twins=[0x2766510, 0x36A5230]),
]
CALLS = {'serialize_key': 0x510D230, 'Frac': 0x5495080, 'do_reserve_and_handle': 0x5963A10,
         'serialize_entry': 0x5090CB0}
GOT = {'memcpy': 'memcpy', 'panicking5panic': 0x1680E60, 'panic_const_add_overflow': 0x1681DA0,
       'panic_const_sub_overflow': 0x1681E40}
SER_RS = b'serde_json/src/ser.rs'
NEG = ('features = ["raw_value"]', 'features = []')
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


def parse(obj):
    secs = sections(obj)
    data = [obj[s['offset']:s['offset'] + s['size']] if s['type'] != 8 else b'' for s in secs]
    byname = dict((s['name'], i) for i, s in enumerate(secs))
    strtab = data[byname['.strtab']]
    syms = []
    for n, info, _o, idx, value, size in struct.iter_unpack('<IBBHQQ', data[byname['.symtab']]):
        syms.append((strtab[n:strtab.index(0, n)].decode(), info & 15, idx, value, size))
    return secs, data, byname, syms


def definitions(objs):
    '''Name -> (section name, bytes) for every defined data symbol of the codegen objects.'''
    defs = dict()
    for o in objs:
        secs, data, _b, syms = parse(o.read_bytes())
        for name, kind, idx, value, size in syms:
            if kind == 1 and 0 < idx < len(secs) and secs[idx]['type'] != 8 and size:
                defs[name] = (secs[idx]['name'], data[idx][value:value + size])
    return defs


def functions(objs, typ):
    defs = definitions(objs)
    out = []
    for o in objs:
        secs, data, byname, syms = parse(o.read_bytes())
        for name, kind, idx, value, size in syms:
            if kind != 2 or '..' + typ + GT not in name or '9serialize' not in name:
                continue
            relocs = []
            rela = byname.get('.rela' + secs[idx]['name'])
            for off, info, addend in struct.iter_unpack('<QQq', data[rela]) if rela is not None else ():
                if value <= off < value + size:
                    sname = syms[info >> 32][0]
                    relocs.append(dict(offset=off - value, kind=info & 0xffffffff, addend=addend, symbol=sname,
                                       section=defs.get(sname, ('', b''))[0], data=defs.get(sname, ('', b''))[1]))
            out.append(dict(symbol=name, body=data[idx][value:value + size], relocations=relocs))
    return out


def pick(objs, unit):
    hits = dict()
    for f in functions(objs, unit['type']):
        if len(f['body']) == unit['length']:
            hits.setdefault(f['body'], f)
    require(len(hits) == 1, 'expected one ' + str(unit['length']) + ' B ' + unit['type'] + ' serializer, got ' + str(len(hits)))
    return list(hits.values())[0]


def one_label(table, symbol):
    found = [k for k in table if k in symbol]
    require(len(found) == 1, 'no unique label for ' + symbol[-60:])
    return found[0]


def fields_of(relocs):
    rows = []
    for r in relocs:
        row = dict(offset=r['offset'], width=4, kind=r['kind'], addend=r['addend'])
        if r['kind'] == PLT32:
            row['label'] = one_label(CALLS, r['symbol'])
        elif r['kind'] == GOTPCREL:
            row['label'] = one_label(GOT, r['symbol'])
        else:
            require(r['kind'] == PC32 and r['data'], 'unexpected relocation ' + r['symbol'][-50:])
            if r['section'].startswith('.data.rel.ro') and len(r['data']) == 24:
                row['label'] = 'location'
                row['line_col_hex'] = r['data'][16:24].hex()
            else:
                row['label'] = 'data'
                row['data_hex'] = r['data'].hex()
        rows.append(row)
    return rows


def image_tools(image):
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s['type'] != 8 and s['address'] <= va and va + length <= s['address'] + s['size']]
        o = s['offset'] + va - s['address']
        return image[o:o + length]
    got = [s for s in secs if s['name'] == '.got'][0]
    rd = [s for s in secs if s['name'] == '.rela.dyn'][0]
    dsym = [s for s in secs if s['name'] == '.dynsym'][0]
    dstr = [s for s in secs if s['name'] == '.dynstr'][0]
    dyn = dict()
    for off, info, addend in struct.iter_unpack('<QQq', image[rd['offset']:rd['offset'] + rd['size']]):
        dyn[off] = (info & 0xffffffff, info >> 32, addend)

    def dynname(i):
        n = struct.unpack_from('<I', image, dsym['offset'] + 24 * i)[0]
        o = dstr['offset'] + n
        return image[o:image.index(0, o)].decode()
    return read, got, dyn, dynname


def validate(tools, starts, unit, target, body, fields):
    read, got, dyn, dynname = tools
    start = unit['start']
    result = compare(body, target, [dict(offset=f['offset'], width=4, kind=f['kind'], addend=f['addend'],
                                         label=f['label']) for f in fields])
    require(result['relocation_qualified'], 'non-relocation difference at ' + hex(start))
    bound = []
    for f in fields:
        disp = struct.unpack_from('<i', target, f['offset'])[0]
        va = start + f['offset'] + disp - f['addend']
        row = dict(f)
        if f['kind'] == PLT32:
            require(va in starts and va == CALLS[f['label']], 'call destination ' + f['label'])
        elif f['kind'] == GOTPCREL:
            require(got['address'] <= va < got['address'] + got['size'], 'GOT slot outside .got')
            kind, sym, addend = dyn[va]
            want = GOT[f['label']]
            if isinstance(want, str):
                require(kind == GLOB_DAT and dynname(sym) == want, 'GOT symbol ' + f['label'])
            else:
                require(kind == RELATIVE and addend == want and addend in starts, 'GOT target ' + f['label'])
                row['got_target'] = addend
        elif f['label'] == 'location':
            here = read(va, 24)
            require(here[16:24].hex() == f['line_col_hex'], 'panic Location line/column')
            kind, _s, path = dyn[va]
            require(kind == RELATIVE, 'Location path pointer')
            length = struct.unpack_from('<Q', here, 8)[0]
            require(read(path, length).endswith(SER_RS), 'Location file is not serde_json/src/ser.rs')
        else:
            want = bytes.fromhex(f['data_hex'])
            require(read(va, len(want)) == want, 'data destination at +' + hex(f['offset']))
            if len(want) < 4:
                raise ValueError('short constant needs a pinned VA')
        row['symbol_va'] = va
        bound.append(row)
    return result, bound


def check_window(tools, starts, unit, body, fields):
    target = tools[0](unit['start'], unit['length'])
    result, bound = validate(tools, starts, unit, target, body, fields)
    for i in range(unit['length']):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(tools, starts, unit, bytes(changed), body, fields)
        except (ValueError, KeyError):
            continue
        raise ValueError('undetected change at +' + str(i) + ' in ' + hex(unit['start']))
    return target, result, bound


def twin_report(tools, ends, unit, bound):
    '''Same-size relocation-equal copies whose call or GOT destinations differ are not credited (rule h).'''
    read, _g, dyn, _n = tools
    for twin in unit['twins']:
        require(ends.get(twin) == twin + unit['length'], 'twin FDE extent ' + hex(twin))
        t = read(twin, unit['length'])
        diff = set()
        for b in bound:
            if b['kind'] not in (PLT32, GOTPCREL):
                continue
            tva = twin + b['offset'] + struct.unpack_from('<i', t, b['offset'])[0] - b['addend']
            if tva != b['symbol_va']:
                diff.add((b['label'], hex(b['symbol_va']), hex(tva)))
        require(diff, 'twin destinations equal: reconsider crediting')
        print('  twin', hex(twin), 'raw-equal', sum(x == y for x, y in zip(read(unit['start'], unit['length']), t)),
              'of', unit['length'], 'destinations canonical->twin',
              ', '.join(d[0] + ' ' + d[1] + '->' + d[2] for d in sorted(diff)), '; not credited (rule h)')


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
        neg = tmp / 'neg'
        shutil.copytree(HERE / 'harness', neg)
        toml = neg / 'Cargo.toml'
        text = toml.read_text()
        require(text.count(NEG[0]) == 1, 'negative marker')
        toml.write_text(text.replace(NEG[0], NEG[1]))
        objs_n = cargo_objects(neg, tmp / 'n')
        neg_sizes, neg_bodies = dict(), set()
        for unit in UNITS:
            nf = functions(objs_n, unit['type'])
            neg_sizes[unit['type']] = sorted(set(len(x['body']) for x in nf))
            neg_bodies.update(x['body'] for x in nf)
        return built, neg_sizes, neg_bodies


def main():
    mode = sys.argv[1:]
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == SHA, 'expected pinned #115')
    tools = image_tools(image)
    _, frames, _ = fde_extents(image)
    starts = set(x['start'] for x in frames)
    ends = dict((x['start'], x['end']) for x in frames)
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
        print('negative control (serde_json without the raw_value feature) serialize sizes:', neg_sizes)
        require(not any(b in neg_bodies for b in bodies), 'negative control reproduces a rebuilt body')
        if mode == ['--build']:
            require([b.hex() for b in bodies] == hexes, 'rebuilt.hex drift')
        negative = dict(change='serde_json built without the raw_value feature', sizes=neg_sizes)
    else:
        bodies = [bytes.fromhex(h) for h in hexes]
        old = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
        keep = ('offset', 'width', 'kind', 'addend', 'label', 'data_hex', 'line_col_hex')
        fieldss = [[dict((k, r[k]) for k in keep if k in r) for r in rec['relocations']] for rec in old['records']]
        negative = old['negative_control']
    records = []
    offset = 0
    for unit, body, fields in zip(UNITS, bodies, fieldss):
        require(len(body) == unit['length'], 'body length')
        target, result, bound = check_window(tools, starts, unit, body, fields)
        print(unit['id'], hex(unit['start']),
              dict((k, result[k]) for k in ('bytes', 'raw_equal_bytes', 'relocation_qualified')),
              len(bound), 'relocations bound,', unit['length'], 'one-bit corruptions rejected')
        twin_report(tools, ends, unit, bound)
        records.append(dict(id=unit['id'], type=unit['type'], start=unit['start'],
                            end=unit['start'] + unit['length'], source_offset=offset,
                            target_body_sha256=sha(target), source_body_sha256=sha(body),
                            relocations=bound, comparison=result))
        offset += unit['length']
    require(len(records) == len(UNITS), 'missing records')
    report = dict(target_sha256=SHA, harness='harness/src/main.rs',
                  harness_sha256=sha((HERE / 'harness/src/main.rs').read_bytes()),
                  toolchain='rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen objects via -C save-temps',
                  crates='serde 1.0.229, serde_json 1.0.145 (raw_value), rmp-serde 1.3.0, tikv-jemallocator 0.6.0 (harness/Cargo.lock)',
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
