"""Resolve the #115 32-byte key promotion and the three matched child functions."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_insert import HERE, ROOT, SOURCE, rules, build, digest, require, rejected

PROMOTE = 0x388cc70
CHILDREN = {45: 0x3daec70, 204: 0x35617f0, 310: 0x4374530, 350: 0x3700af0}
EXPECTED = {
    45: ('SpecFromIter', 0x3daec70), 100: ('_rjem_malloc', 0x6355830),
    204: ('6append', 0x35617f0), 265: ('_rjem_sdallocx', 0x635de30),
    310: ('insertion_sort_shift_left', 0x4374530), 331: ('handle_alloc_error', 0x141e251),
    350: ('driftsort_main', 0x3700af0), 391: ('_rjem_sdallocx', 0x635de30),
    399: ('_Unwind_Resume', 0x63f0a50),
}


def library(path):
    deps = path/'target'/rules.TRIPLE/'release/deps'
    jemalloc, = deps.glob('libtikv_jemallocator-*.rlib')
    out = path/'promotion'
    out.mkdir()
    shutil.copytree(SOURCE/'src/l1_map', out/'l1_map')
    src = (SOURCE/'src/main.rs').read_text()
    lib = src[:src.index('macro_rules! layouts')] + """macro_rules! layouts {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(mod $name {
            use super::*;
            pub static INSERT: fn(&mut L1Map<$key,$value>, $key, $value) -> Option<$value> = L1Map::insert;
        })*
        pub fn retain() { $(black_box(&$name::INSERT);)* }
    };
}

layouts! {
    digest: [u8;32] => ();
""" + src.split('layouts! {')[1]
    (out/'lib.rs').write_text(lib)
    (out/'main.rs').write_text('fn main() { voter::retain(); }\n')
    flags = ['rustc', '+1.95.0', '-L', f'dependency={deps}', '--extern',
             f'tikv_jemallocator={jemalloc}', '--edition=2024', '-C', 'opt-level=3',
             '-C', 'overflow-checks=yes', '-C', 'codegen-units=16', '-C', 'save-temps',
             '--out-dir', str(out), '-Csymbol-mangling-version=v0']
    subprocess.run([*flags, '--crate-name', 'voter', '--crate-type', 'rlib', '-C',
                    'embed-bitcode=yes', '-C', 'relocation-model=pic', str(out/'lib.rs')], check=True)
    subprocess.run([*flags, '--crate-name', 'driver', '-C', 'lto=thin', '--extern',
                    f'voter={out}/libvoter.rlib', str(out/'main.rs')], check=True)
    return out


def objects(directory):
    functions, units = {}, []
    for path in sorted(directory.glob('driver.voter.*.rcgu.o.rcgu.o')):
        obj = rules.Object(path)
        obj.others = units
        units.append(obj)
        for name, kind, section, start, size in obj.symbols:
            if kind == 2 and section and size:
                functions.setdefault(name, []).append((obj, section, start, size))
    return functions


def extract(functions, name):
    (obj, section, start, size), = functions[name]
    code = obj.content(section)[start:start+size]
    rows = []
    for pos, kind, addend, symbol in obj.relocations(section):
        if start <= pos < start+size:
            off = pos-start
            require(kind in (2, 4, 9) and addend == -4 and code[off:off+4] == bytes(4), 'RELA')
            row = dict(offset=off, kind=kind, addend=addend, symbol=symbol)
            if kind == 2 and symbol not in functions and not symbol.startswith('_R'):
                row.update(symbol='constant', constant=rules.shared.constant(obj, symbol))
            rows.append(row)
    table = next((obj.content(i) for i, label in enumerate(obj.names)
                  if label == '.gcc_except_table.'+name), b'')
    return code, rows, table


def validate(t, va, code, rows, table):
    body, operands = rules.compare(t, va, code, rows, table)
    if va == PROMOTE:
        require([r['offset'] for r in rows] == list(EXPECTED), 'promotion fields')
        for r, dest in zip(rows, operands, strict=True):
            family, expected = EXPECTED[r['offset']]
            require(family in r['symbol'] and dest['destination'] == hex(expected), family)
            if r['offset'] == 350:
                require(dest['slot'] == '0x64e5860', 'sort slot')
    return dict(fde=t.fdes[va], target_sha256=digest(body), object_sha256=digest(code),
                size=len(body), raw_equal=sum(a == b for a, b in zip(body, code, strict=True)),
                fields=rows, operands=operands, lsda=table.hex())


def analyze(t, directory):
    functions = objects(directory)
    parent, = [k for k in functions if '5L1MapAhj20_uE6insert' in k]
    _, parent_rows, _ = extract(functions, parent)
    name, = [row['symbol'] for row in parent_rows if '8BTreeMapAhj20_uE' in row['symbol']
             and '9from_iter' in row['symbol']]
    code, rows, table = extract(functions, name)
    names = {PROMOTE: name}
    names.update({CHILDREN[r['offset']]: r['symbol'] for r in rows if r['offset'] in CHILDREN})
    records, blob = {}, bytearray()
    for va, key in names.items():
        code, fields, table = extract(functions, key)
        if va == 0x3daec70:
            require((len(code), len(t.body(va))) == (432, 623), 'vector mismatch changed')
            records[hex(va)] = dict(symbol=key, object_sha256=digest(code), target_sha256=digest(t.body(va)),
                                    target_length=623, probe_length=432, offset=len(blob))
        else:
            record = validate(t, va, code, fields, table)
            records[hex(va)] = dict(symbol=key, offset=len(blob), **record)
            print(hex(va), len(code), 'raw equal', record['raw_equal'], 'fields', len(fields))
            rejected(validate, t, va, code[:-1], fields, table)
            rejected(validate, t, va, code, fields[:-1], table)
            masked = {p for r in fields for p in range(r['offset'], r['offset']+4)}
            for pos in set(range(len(code))) - masked:
                bad = bytearray(code)
                bad[pos] ^= 1
                rejected(validate, t, va, bytes(bad), fields, table)
            if table:
                rejected(validate, t, va, code, fields, bytes([table[0]^1])+table[1:])
            if va == PROMOTE:
                for r in fields:
                    changed = [dict(item, symbol='_Unwind_Resume' if item['offset'] != 399
                                    else '_rjem_malloc') if item == r else item for item in fields]
                    rejected(validate, t, va, code, changed, table)
        blob.extend(code)
    return json.dumps(dict(target_sha256=digest(t.data), caller=parent, records=records), indent=2)+'\n', blob


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = rules.Target()
    print('RE-010 #3917 node #115', digest(t.data))
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as scratch:
        runs = []
        for tag in ('a', 'b'):
            path = Path(scratch)/tag
            build(path)
            runs.append(analyze(t, library(path)))
    require(runs[0] == runs[1], 'build drift')
    doc, bodies = runs[0]
    for name, data in [('promotion.json', doc.encode()), ('promotion.bin', bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print('Two builds agree. Rejected truncations, missing fields, opcode/data changes, LSDA and symbol changes.')


if __name__ == '__main__':
    main()
