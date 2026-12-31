"""RE-004: node #115 DayRates (keys b, n: FeeRateMap skipped when zero; e: chrono::NaiveDate) rmp-serde serializer 0x54981f0.

The harness is a three-crate workspace: ftypes (fee types and their own serializer callers), tracker (a second crate
that serializes the same types again) and the binary. The compared body is tracker DayRates::serialize mono; the
ftypes copy of the same mono is reported with its size and is not used.
Default mode replays rebuilt.hex/records.json against the pinned #115 image (no build).
--build rebuilds harness/ (cargo --offline --locked, ThinLTO save-temps) and requires the fresh
object to reproduce rebuilt.hex and the relocation list, then runs the negative control.
--write regenerates rebuilt.hex/records.json from a fresh build. No target execution.
"""
from hashlib import sha256
import json
import re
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
WINDOWS = [('node115-fees-day-rates-rmp-54981f0', 0x54981F0, 0x54984DE)]
LENGTH = 750
TYPE = 'DayRates'
STRINGS = [b'FeeRateMapSerde', b'b', b'n', b'e']
# Observed .rodata addresses of the 1-byte keys; a 1-byte content check alone accepts other b/n/e bytes.
STRING_VA = {'FeeRateMapSerde': 0x929BE6, 'b': 0x928F88, 'n': 0x928F87, 'e': 0x928F77}
# Observed call destinations; the FeeRateMapSerde newtype serializer and collect_str (NaiveDate) stay out of line.
CALL_VA = {'write_map_len': 0x57CE100, 'write_array_len': 0x57CEBA0, 'write_str': 0x57CF860,
           'serialize_newtype_struct': 0x52F88E0, 'collect_str': 0x53072D0}
CALLEES = ['write_map_len', 'write_array_len', 'write_str', 'serialize_newtype_struct', 'collect_str']
NEGATIVE = [('#[serde(rename = "n", skip_serializing_if = "zero_map")]', '#[serde(rename = "n")]')]
HARNESS_FILES = ['Cargo.toml', 'Cargo.lock', 'src/main.rs', 'ftypes/Cargo.toml', 'ftypes/src/lib.rs',
                 'tracker/Cargo.toml', 'tracker/src/lib.rs']
PC32, PLT32 = 2, 4


def _strict_object_pairs_223_0204(pairs):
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
    objs = sorted((out / 'release/deps').glob('hl_node115_stake_rmp-*.rcgu.o'))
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


def copies(objs):
    '''Sizes of every TYPE::serialize mono per crate (ftypes, tracker).'''
    out = dict()
    for o in objs:
        crate = 'tracker' if '.tracker-' in o.name else 'ftypes' if '.ftypes-' in o.name else 'other'
        for f in functions(o.read_bytes()):
            out.setdefault(crate, []).append(len(f['body']))
    return dict((k, sorted(v)) for k, v in sorted(out.items()))


def pick(objs):
    hits = []
    for o in objs:
        if '.tracker-' not in o.name:
            continue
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
            require(va == STRING_VA[f['label']], 'string address ' + f['label'])
        else:
            require(va in starts, 'call destination is not an FDE start')
            require(va == CALL_VA[f['label']], 'call destination ' + f['label'])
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
        objs = cargo_objects(HERE / 'harness', tmp / 'a')
        print('built', TYPE + '::serialize monos per crate (sizes):', copies(objs))
        f = pick(objs)
        g = pick(cargo_objects(HERE / 'harness', tmp / 'b'))
        require(f['body'] == g['body'], 'two builds differ')
        neg = tmp / 'neg'
        shutil.copytree(HERE / 'harness', neg)
        chrono = re.compile(r'path = "(\.\./)+src/node115-base/vendor/chrono-0\.4\.38"')
        for toml in sorted(neg.rglob('Cargo.toml')):
            text = toml.read_text()
            require(len(chrono.findall(text)) == 1, 'chrono path dependency in ' + str(toml))
            toml.write_text(chrono.sub('path = ' + json.dumps(str(ROOT / 'src/node115-base/vendor/chrono-0.4.38')), text))
        main = neg / 'ftypes/src/lib.rs'
        text = main.read_text()
        for a, b in NEGATIVE:
            require(text.count(a) == 1, 'negative marker ' + a)
            text = text.replace(a, b)
        main.write_text(text)
        nf = [x for o in cargo_objects(neg, tmp / 'n') for x in functions(o.read_bytes())]
        sizes = sorted(len(x['body']) for x in nf)
        return f, sizes, [x['body'] for x in nf]


TWINS = [0x3C1B380]


def twin_report(read, frames, fields):
    '''Same-size FDEs that are at least 70% raw-equal to the canonical body. None is credited: each
    one either references other strings or calls rmp helper copies whose bodies differ from the canonical
    callees (audit rule h), so this source does not cover them.'''
    ends = dict((x['start'], x['end']) for x in frames)
    a = read(WINDOWS[0][1], LENGTH)
    for twin in TWINS:
        require(ends.get(twin) == twin + LENGTH, 'twin FDE extent')
        b = read(twin, LENGTH)
        same_strings, same_callees = True, True
        for f in fields:
            da = WINDOWS[0][1] + f['offset'] + 4 + struct.unpack_from('<i', a, f['offset'])[0]
            db = twin + f['offset'] + 4 + struct.unpack_from('<i', b, f['offset'])[0]
            if f['kind'] == PC32:
                same_strings &= read(db, len(f['label'])) == f['label'].encode()
            else:
                same_callees &= db == da
        print('twin', hex(twin), 'raw-equal', sum(x == y for x, y in zip(a, b)), 'of', LENGTH,
              'same strings', same_strings, 'same callees', same_callees)
        require(not (same_strings and same_callees), 'twin with equal strings and callees: reconsider crediting it')
    print('twin not credited: strings or callees differ (audit rule h)')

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
        print('negative control (no skip_serializing_if on n)', TYPE + '::serialize sizes:', neg_sizes)
        require(body not in neg_bodies, 'negative control reproduces the rebuilt body')
        if mode == ['--build']:
            require(body.hex() + '\n' == (HERE / 'rebuilt.hex').read_text(), 'rebuilt.hex drift')
        negative = dict(change='n without skip_serializing_if', sizes=neg_sizes)
    else:
        body = bytes.fromhex((HERE / 'rebuilt.hex').read_text())
        old = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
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
    report = dict(target_sha256=SHA, harness='harness/tracker/src/lib.rs (DayRates type in harness/ftypes/src/lib.rs)',
                  harness_sha256=dict((p, sha((HERE / 'harness' / p).read_bytes())) for p in HARNESS_FILES),
                  toolchain='rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen objects via -C save-temps',
                  crates='serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0, chrono 0.4.38 (vendored path) (harness/Cargo.lock)',
                  negative_control=negative, records=records)
    out = json.dumps(report, indent=2) + '\n'
    if mode == ['--write']:
        (HERE / 'rebuilt.hex').write_text(body.hex() + '\n')
        (HERE / 'records.json').write_text(out)
    require((HERE / 'records.json').read_text() == out, 'records.json drift')
    print('RE-004 #115', SHA, len(WINDOWS), 'window(s),', len(WINDOWS) * LENGTH, 'bytes relocation-qualified')


if __name__ == '__main__':
    main()
