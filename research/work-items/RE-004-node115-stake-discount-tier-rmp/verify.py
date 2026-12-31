"""RE-004: node #115 staking discount tier (boms, discount) rmp-serde serializer.

Default mode replays rebuilt.hex/records.json against the pinned #115 image (no build).
--build rebuilds harness/ (cargo --offline --locked, ThinLTO save-temps) and requires the fresh
object to reproduce rebuilt.hex and the relocation list, then runs the negative control.
--write regenerates rebuilt.hex/records.json from a fresh build. No target execution.
"""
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
WINDOWS = [('node115-fees-stake-discount-tier-rmp-54975d0', 0x54975D0, 0x54976CF)]
LENGTH = 255
TYPE = 'StakeDiscountTier'
STRINGS = [b'boms', b'discount']
CALLEES = ['write_map_len', 'write_array_len', 'write_str', 'write_f64']
NEGATIVE = [('pub bps_of_max_supply_staked: Frac,', 'pub bps_of_max_supply_staked: f64,'),
            ('pub discount: Frac,', 'pub discount: f64,'),
            ('bps_of_max_supply_staked: vip::Frac(1.0), discount: vip::Frac(0.5)',
             'bps_of_max_supply_staked: 1.0, discount: 0.5')]
PC32, PLT32 = 2, 4


def _strict_object_pairs_220_0034(pairs):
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


def functions(obj):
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
        if kind != 2 or '..' + TYPE + '$GT$' not in name or '9serialize' not in name:
            continue
        body = data[idx][value:value + size]
        rela = byname.get('.rela' + secs[idx]['name'])
        relocs = []
        if rela is not None:
            for off, info, addend in struct.iter_unpack('<QQq', data[rela]):
                sname, skind, sidx, svalue, _ = syms[info >> 32]
                target = None
                if skind != 2 and sidx < len(secs) and secs[sidx]['type'] != 8:
                    target = data[sidx][svalue:svalue + 32]
                relocs.append(dict(offset=off - value, kind=info & 0xffffffff, addend=addend,
                                   symbol=sname, symbol_bytes=target))
        out.append(dict(symbol=name, body=body, relocations=relocs))
    return out


def pick(objs):
    hits = []
    for o in objs:
        for f in functions(o.read_bytes()):
            if any('write_map_len' in r['symbol'] for r in f['relocations']):
                hits.append(f)
    require(len(hits) == 1, 'expected one rmp ' + TYPE + ' serializer, got ' + str(len(hits)))
    return hits[0]


def fields_of(relocs):
    rows = []
    for r in relocs:
        require(r['kind'] in (PC32, PLT32) and r['addend'] == -4, 'unexpected relocation kind')
        if r['kind'] == PLT32:
            label, = [c for c in CALLEES if c in r['symbol']]
        else:
            label, = [s.decode() for s in STRINGS if r['symbol_bytes'].startswith(s)]
        rows.append(dict(offset=r['offset'], width=4, kind=r['kind'], addend=-4, label=label))
    return rows


def image_reader(image):
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s['flags'] & 2 and s['type'] != 8
              and s['address'] <= va and va + length <= s['address'] + s['size']]
        o = s['offset'] + va - s['address']
        return image[o:o + length]
    return read


def validate(read, starts, start, target, body, fields):
    result = compare(body, target, fields)
    require(result['relocation_qualified'], 'non-relocation difference at ' + hex(start))
    bound = []
    dest = dict()
    for f in fields:
        disp = struct.unpack_from('<i', target, f['offset'])[0]
        va = start + f['offset'] + 4 + disp
        require(dest.setdefault(f['label'], va) == va, 'one label, two destinations')
        if f['kind'] == PC32:
            require(read(va, len(f['label'])) == f['label'].encode(), 'string destination ' + f['label'])
        else:
            require(va in starts, 'call destination is not an FDE start')
        row = dict(f)
        row['symbol_va'] = va
        bound.append(row)
    return result, bound


def check_window(read, starts, start, body, fields):
    target = read(start, LENGTH)
    result, bound = validate(read, starts, start, target, body, fields)
    for i in range(LENGTH):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(read, starts, start, bytes(changed), body, fields)
        except ValueError:
            continue
        raise ValueError('undetected change at +' + str(i))
    return target, result, bound


def build_records():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        f = pick(cargo_objects(HERE / 'harness', tmp / 'a'))
        g = pick(cargo_objects(HERE / 'harness', tmp / 'b'))
        require(f['body'] == g['body'], 'two builds differ')
        neg = tmp / 'neg'
        shutil.copytree(HERE / 'harness', neg)
        main = neg / 'src/main.rs'
        text = main.read_text()
        for a, b in NEGATIVE:
            require(text.count(a) == 1, 'negative marker ' + a)
            text = text.replace(a, b)
        main.write_text(text)
        nf = [x for o in cargo_objects(neg, tmp / 'n') for x in functions(o.read_bytes())]
        sizes = sorted(len(x['body']) for x in nf)
        return f, sizes, [x['body'] for x in nf]


TWIN = 0x2766080


def twin_report(read, frames, fields):
    '''Same-size copy at TWIN: same strings, but its calls land on other rmp helper copies whose
    bodies differ from the canonical callees, so it is a different monomorphization and is not credited.'''
    ends = dict((x['start'], x['end']) for x in frames)
    require(ends.get(TWIN) == TWIN + LENGTH, 'twin FDE extent')
    a, b = read(WINDOWS[0][1], LENGTH), read(TWIN, LENGTH)
    rows = []
    for f in fields:
        if f['kind'] != PLT32:
            continue
        da = WINDOWS[0][1] + f['offset'] + 4 + struct.unpack_from('<i', a, f['offset'])[0]
        db = TWIN + f['offset'] + 4 + struct.unpack_from('<i', b, f['offset'])[0]
        rows.append((f['label'], hex(da), ends[da] - da, hex(db), ends[db] - db))
    print('twin', hex(TWIN), 'raw-equal to canonical', sum(x == y for x, y in zip(a, b)), 'of', LENGTH)
    for r in sorted(set(rows)):
        print('  callee', r[0], 'canonical', r[1], r[2], 'B; twin', r[3], r[4], 'B')
    require(any(r[2] != r[4] for r in rows), 'twin callees equal: reconsider crediting the twin')
    print('twin not credited: callee bodies differ (audit rule h)')


def main():
    mode = sys.argv[1:]
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == SHA, 'expected pinned #115')
    read = image_reader(image)
    _, frames, _ = fde_extents(image)
    starts = set(x['start'] for x in frames)
    for _id, start, end in WINDOWS:
        frame, = [x for x in frames if x['start'] == start]
        require(frame['end'] == end and end - start == LENGTH and frame['section'] == '.text', 'FDE extent')
    if mode in (['--build'], ['--write']):
        f, neg_sizes, neg_bodies = build_records()
        body = f['body']
        fields = fields_of(f['relocations'])
        print('built', f['symbol'], len(body), 'bytes', len(fields), 'relocations')
        print('negative control (fields as plain f64)', TYPE + '::serialize sizes:', neg_sizes)
        require(body not in neg_bodies, 'negative control reproduces the rebuilt body')
        if mode == ['--build']:
            require(body.hex() + '\n' == (HERE / 'rebuilt.hex').read_text(), 'rebuilt.hex drift')
        negative = dict(change='boms and discount as plain f64 instead of a derived f64 newtype', sizes=neg_sizes)
    else:
        body = bytes.fromhex((HERE / 'rebuilt.hex').read_text())
        old = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
        fields = [dict(offset=r['offset'], width=4, kind=r['kind'], addend=-4, label=r['label'])
                  for r in old['records'][0]['relocations']]
        negative = old['negative_control']
    twin_report(read, frames, fields)
    records = []
    for wid, start, end in WINDOWS:
        target, result, bound = check_window(read, starts, start, body, fields)
        print(wid, hex(start), dict((k, result[k]) for k in ('bytes', 'raw_equal_bytes', 'relocation_qualified')),
              len(bound), 'relocations bound,', LENGTH, 'one-bit corruptions rejected')
        records.append(dict(id=wid, start=start, end=end, source_offset=0, target_body_sha256=sha(target),
                            source_body_sha256=sha(body), relocations=bound, comparison=result))
    report = dict(target_sha256=SHA, harness='harness/src/main.rs',
                  harness_sha256=sha((HERE / 'harness/src/main.rs').read_bytes()),
                  toolchain='rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen objects via -C save-temps',
                  crates='serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0 (harness/Cargo.lock)',
                  negative_control=negative, records=records)
    out = json.dumps(report, indent=2) + '\n'
    if mode == ['--write']:
        (HERE / 'rebuilt.hex').write_text(body.hex() + '\n')
        (HERE / 'records.json').write_text(out)
    require((HERE / 'records.json').read_text() == out, 'records.json drift')
    print('RE-004 #115', SHA, len(WINDOWS), 'window(s),', len(WINDOWS) * LENGTH, 'bytes relocation-qualified')


if __name__ == '__main__':
    main()
