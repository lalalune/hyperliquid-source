#!/usr/bin/env python3
"""Rebuild the standard-library code behind L1Map rows and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions
"""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
INSERT = HERE.parent/'RE-001-node115-alt-l1map-insert/rebuild.py'
spec = importlib.util.spec_from_file_location('l1map_insert_rebuild', INSERT)
insert = importlib.util.module_from_spec(spec)
spec.loader.exec_module(insert)
MINIMUM = 150
L1MAP_CHECKS = {(60, 13), (64, 17)}


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=16l1map_rows_probe)', '', symbol))


def compile_probe(directory):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--target', 'x86_64-unknown-linux-gnu', '--', '-Ccodegen-units=16', '-Csave-temps'],
                   cwd=HERE, env=env, check=True)


def constant(obj, name):
    """Describe a private constant: its bytes and, for a panic location, the path it points to."""
    obj = next((o for o in (obj, *obj.others) if any(s[0] == name and s[2] for s in o.symbols)), None)
    if obj is None:
        raise ValueError(f'No object defines {name}')
    _, _, section, value, size = next(s for s in obj.symbols if s[0] == name and s[2])
    data = obj.content(section)[value:value+size] if size else obj.content(section)[value:]
    links = [r for r in obj.relocations(section) if value <= r[0] < value+len(data)]
    if not links:
        return dict(bytes=data.hex())
    if len(links) != 1 or links[0][0] != value or links[0][1] != 1 or len(data) != 24:
        raise ValueError((name, links, len(data)))
    _, _, at, length = next(s for s in obj.symbols if s[0] == links[0][3] and s[2])[1:]
    size, line, column = struct.unpack_from('<QII', data, 8)
    begin = at+links[0][2]
    path = obj.content(next(s for s in obj.symbols if s[0] == links[0][3] and s[2])[2])[begin:begin+size].decode()
    return dict(path=re.sub(r'^.*?(?=library/|src/l1_map)', '', path), line=line, column=column)


def functions(directory):
    """Every compiled function with one body, as (code, relocations, exception table, constants)."""
    found, repeated, objects = {}, set(), []
    for path in sorted((Path(directory)/'x86_64-unknown-linux-gnu/release/deps').glob('l1map_rows_probe-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        obj = insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < MINIMUM:
                continue
            code = obj.content(section)[value:value+size]
            rows = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            entry = (code, rows, obj.content(table) if table else b'', obj)
            if portable(name) in found:
                repeated.add(portable(name))
            found[portable(name)] = entry
    return {k: v for k, v in found.items() if k not in repeated}


def describe(entry):
    """Make an extracted function independent of its object file."""
    code, rows, table, obj = entry
    defined = {s[0] for s in obj.symbols if s[1] == 2 and s[2]}
    code = bytearray(code)
    out = []
    for offset, kind, addend, name in rows:
        code[offset:offset+4] = bytes(4)
        row = dict(offset=offset, kind=kind, addend=addend, symbol=portable(name))
        if kind == 2 and name not in defined and not name.startswith('_R'):
            row.update(symbol='constant', constant=constant(obj, name))
        out.append(row)
    return bytes(code), out, table


def check_constant(target, start, row, address):
    want = row['constant']
    if 'bytes' in want:
        data = bytes.fromhex(want['bytes'])
        if target.read(address, len(data)) != data:
            raise ValueError((hex(start), row['offset'], 'other constant'))
        return dict(destination=hex(address), bytes=len(data))
    size, line, column = struct.unpack('<QII', target.read(address+8, 16))
    path = target.read(target.relative[address], size).decode()
    if want['path'] == 'src/l1_map.rs':
        same = path.endswith('base/src/l1_map/entry.rs') and (line, column) in L1MAP_CHECKS
        path = 'base/src/l1_map/entry.rs'
    else:
        tail = want['path'].removeprefix('library/')
        same = path.endswith('/library/'+tail) and (line, column) == (want['line'], want['column'])
        path = tail
    if not same:
        raise ValueError((hex(start), row['offset'], path, line, column, want))
    return dict(destination=hex(address), location=f'{path}:{line}:{column}')


def compare(target, start, code, rows, table):
    body = target.body(start)
    masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
        raise ValueError(f'{start:#x} differs outside its relocation fields')
    lsda = target.fdes[start]['lsda']
    if bool(lsda) != bool(table) or (table and target.read(lsda, len(table)) != table):
        raise ValueError(f'{start:#x} has another exception table')
    operands, seen = [], {}
    for row in rows:
        address = start+row['offset']+struct.unpack_from('<i', body, row['offset'])[0]-row['addend']
        if 'constant' in row:
            found = check_constant(target, start, row, address)
        else:
            found = insert.resolve(target, start, body, (row['offset'], row['kind'], row['addend'], row['symbol']))
            if 'text' in found or 'location' in found:
                raise ValueError((hex(start), row['offset'], 'data where code is expected'))
            if seen.setdefault((row['symbol'], row['addend']), found) != found:
                raise ValueError(f'{start:#x} sends one symbol to two places')
        operands.append(dict(offset=row['offset'], **found))
    return body, operands


def kind(symbol):
    """Name the generic function family from the mangled name."""
    for name in ('insert_in_place', 'binary_search_by', 'bulk_push', 'insert_recursing', 'insert_entry', 'wrap_copy',
                 'dying_next', 'smallsort', 'driftsort', 'drop_in_place', 'from_iter', 'entry', 'next', 'drop'):
        if re.search(rf'\d+{name}', symbol):
            return name
    raise ValueError(symbol)


def discover(target, built):
    """Equal functions for every FDE that no other packet registers."""
    from byte_progress import load_registry
    owned = [(w['start'], w['end']) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'
             and HERE.name not in w['evidence']]
    starts = {a for a, _ in owned}
    by_size = {}
    for start, row in target.fdes.items():
        if start not in starts and not any(a < row['end'] and start < b for a, b in owned):
            by_size.setdefault(row['end']-start, []).append(start)
    found, rejected = {}, []
    for name in sorted(built):
        code, rows = built[name][:2]
        masked = {i for r in rows for i in range(r[0], r[0]+4)}
        if len(code)-len(masked) < len(code)//2:
            continue
        for start in by_size.get(len(code), []):
            body = target.body(start)
            if start in found or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
                continue
            try:
                compare(target, start, *describe(built[name]))
            except (KeyError, ValueError) as error:
                rejected.append((hex(start), len(code), kind(name), str(error)[:160]))
                continue
            found[start] = name
    return found, [r for r in rejected if int(r[0], 16) not in found]


def run(directory=None, search=False):
    target = insert.Target()
    old = json.loads((HERE/'records.json').read_bytes()) if (HERE/'records.json').exists() else None
    if directory:
        built = functions(directory)
        if search:
            names, rejected = discover(target, built)
            for row in rejected:
                print('rejected', *row)
        else:
            names = {r['start']: old['functions'][r['function']]['symbol'] for r in old['records']}
        source = {n: describe(built[n]) for n in set(names.values())}
    else:
        names = {r['start']: old['functions'][r['function']]['symbol'] for r in old['records']}
        stored = (HERE/'bodies.bin').read_bytes()
        source = {f['symbol']: (stored[f['source_offset']:f['source_offset']+f['length']], f['relocations'],
                                bytes.fromhex(f['exception_table'])) for f in old['functions']}
    index, rows, records, blob = {}, [], [], b''
    for start in sorted(names):
        name = names[start]
        code, relocations, table = source[name]
        if name not in index:
            index[name] = len(rows)
            rows.append(dict(symbol=name, kind=kind(name), length=len(code), source_offset=len(blob),
                             exception_table=table.hex(), relocations=relocations))
            blob += code
        body, operands = compare(target, start, code, relocations, table)
        records.append(dict(start=start, end=start+len(body), function=index[name],
                            source_offset=rows[index[name]]['source_offset'],
                            target_body_sha256=sha256(body).hexdigest(), source_body_sha256=sha256(code).hexdigest(),
                            relocations=[dict(offset=r['offset'], kind=r['kind'], width=4, addend=r['addend'])
                                         for r in relocations],
                            operands=operands))
    kinds = {}
    for r in records:
        row = kinds.setdefault(rows[r['function']]['kind'], dict(windows=0, bytes=0))
        row['windows'] += 1
        row['bytes'] += r['end']-r['start']
    report = dict(work_item=HERE.name, target='node115', target_sha256=insert.SHA, compiler='rustc 1.95.0',
                  totals=dict(functions=len(rows), windows=len(records), bytes=sum(r['bytes'] for r in kinds.values()),
                              relocation_fields=sum(len(r['relocations']) for r in records)),
                  kinds=dict(sorted(kinds.items())), functions=rows, records=records)
    return report, blob


def main():
    directory = None
    if '--build' in sys.argv:
        directory = Path(sys.argv[sys.argv.index('--build')+1]).resolve()
        compile_probe(directory)
    report, blob = run(directory, '--discover' in sys.argv)
    text = json.dumps(report, indent=1)+'\n'
    if '--write' in sys.argv and directory:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    elif text != (HERE/'records.json').read_text(encoding="utf-8") or blob != (HERE/'bodies.bin').read_bytes():
        raise ValueError('The packet is stale')
    print(json.dumps(dict(**report['totals'], **report['kinds'])))


if __name__ == '__main__':
    main()
