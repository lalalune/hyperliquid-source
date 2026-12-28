#!/usr/bin/env python3
"""Rebuild `L1Map::insert` with `entry` left out of line and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every FDE that no other packet registers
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
spec = importlib.util.spec_from_file_location('l1map_rows_rebuild', HERE.parent/'RE-001-node115-alt-l1map-rows/rebuild.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
Target, Object, resolve = shared.insert.Target, shared.insert.Object, shared.insert.resolve
TRIPLE = 'x86_64-unknown-linux-gnu'
CRATE = 'l1map_insert_calls_probe'
MINIMUM = 150
FAMILIES = {'insert': r'6l1_mapINt\w+?5L1Map.*6insertB', 'or_insert_with': r'or_insert_with', 'or_insert': r'9or_insertB',
            'into_mut': r'8into_mutB', 'insert_entry': r'12insert_entryB', 'entry': r'5L1Map.*5entryB'}


def portable(symbol):
    """Drop the probe crate's path-dependent disambiguator and the ThinLTO promotion suffix."""
    return re.sub(r'\.llvm\.\d+', '', re.sub(rf'Cs[0-9A-Za-z]+_(?={len(CRATE)}{CRATE})', '', symbol))


def family(symbol):
    """Name the first-party function, or None for library code and probe callers."""
    if f'{CRATE}6l1_map' not in symbol.split('INt', 1)[0]+symbol[:90]:
        return None
    return next((name for name, pattern in FAMILIES.items() if re.search(pattern, symbol)), None)


def compile_probe(directory):
    if any((directory/TRIPLE/'release/deps').glob(f'{CRATE}-*')):
        raise ValueError('Build into a directory without an older probe')
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '--target', TRIPLE, '--',
                    '-Csave-temps'], cwd=HERE, env=env, check=True)


def functions(directory):
    """First-party functions of the probe: symbol -> (code, rows, exception table)."""
    found, repeated, objects = {}, set(), []
    for path in sorted((Path(directory)/TRIPLE/'release/deps').glob(f'{CRATE}-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            obj = Object(path)
            obj.others = objects
            objects.append(obj)
    for obj in objects:
        defined = {s[0] for s in obj.symbols if s[1] == 2 and s[2]}
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < MINIMUM or not family(portable(name)):
                continue
            code = bytearray(obj.content(section)[value:value+size])
            rows = []
            for at, sort, addend, symbol in obj.relocations(section):
                if not value <= at < value+size:
                    continue
                code[at-value:at-value+4] = bytes(4)
                row = dict(offset=at-value, kind=sort, addend=addend, symbol=portable(symbol))
                if sort == 2 and symbol not in defined and not symbol.startswith('_R'):
                    row.update(symbol='constant', constant=shared.constant(obj, symbol))
                rows.append(row)
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            if portable(name) in found:
                repeated.add(portable(name))
            found[portable(name)] = (bytes(code), rows, obj.content(table) if table else b'')
    return {k: v for k, v in found.items() if k not in repeated}


def check_constant(target, start, row, address):
    """A message must have the same bytes. A location must have the same file, line and column."""
    want = row['constant']
    if 'bytes' in want:
        data = bytes.fromhex(want['bytes'])
        if target.read(address, len(data)) != data:
            raise ValueError((hex(start), row['offset'], 'other constant'))
        return dict(destination=hex(address), bytes=len(data))
    size, line, column = struct.unpack('<QII', target.read(address+8, 16))
    path = target.read(target.relative[address], size).decode()
    tail = 'base/'+want['path'] if want['path'].startswith('src/') else want['path']
    if not (path == tail or path.endswith('/'+tail)) or (line, column) != (want['line'], want['column']):
        raise ValueError((hex(start), row['offset'], path, line, column, want))
    return dict(destination=hex(address), location=f'{tail}:{line}:{column}')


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
            found = resolve(target, start, body, (row['offset'], row['kind'], row['addend'], row['symbol']))
            if 'text' in found or 'location' in found:
                raise ValueError((hex(start), row['offset'], 'data where code is expected'))
            if seen.setdefault((row['symbol'], row['addend']), found) != found:
                raise ValueError(f'{start:#x} sends one symbol to two places')
        operands.append(dict(offset=row['offset'], **found))
    return body, operands


def discover(target, built):
    """Equal functions for every FDE that no other packet registers."""
    from byte_progress import load_registry
    owned = [(w['start'], w['end']) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'
             and HERE.name not in w['evidence']]
    starts = {a for a, _ in owned}
    sizes = {len(code) for code, _, _ in built.values()}
    by_size = {}
    for start, row in target.fdes.items():
        if row['end']-start in sizes and start not in starts and not any(a < row['end'] and start < b for a, b in owned):
            by_size.setdefault(row['end']-start, []).append(start)
    found, rejected = {}, {}
    for name in sorted(built):
        code, rows, table = built[name]
        for start in by_size.get(len(code), []):
            if start in found:
                continue
            try:
                compare(target, start, code, rows, table)
                found[start] = name
            except (KeyError, ValueError) as error:
                if 'outside its relocation' not in str(error):
                    rejected[start] = (hex(start), len(code), str(error)[:200])
    for start, row in rejected.items():
        if start not in found:
            print('rejected', *row)
    return found


def run(directory=None, search=False):
    target = Target()
    old = json.loads((HERE/'records.json').read_bytes()) if (HERE/'records.json').exists() else None
    if directory:
        source = functions(directory)
        names = discover(target, source) if search else \
            {r['start']: old['functions'][r['function']]['symbol'] for r in old['records']}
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
            rows.append(dict(symbol=name, family=family(name), length=len(code), source_offset=len(blob),
                             exception_table=table.hex(), relocations=relocations))
            blob += code
        body, operands = compare(target, start, code, relocations, table)
        records.append(dict(start=start, end=start+len(body), function=index[name],
                            source_offset=rows[index[name]]['source_offset'], source_size=len(code),
                            target_body_sha256=sha256(body).hexdigest(), source_body_sha256=sha256(code).hexdigest(),
                            relocations=[dict(offset=r['offset'], kind=r['kind'], width=4, addend=r['addend'])
                                         for r in relocations],
                            operands=operands))
    families = {}
    for r in records:
        row = families.setdefault(rows[r['function']]['family'], dict(windows=0, bytes=0))
        row['windows'] += 1
        row['bytes'] += r['end']-r['start']
    report = dict(work_item=HERE.name, target='node115', target_sha256=shared.insert.SHA, compiler='rustc 1.95.0',
                  totals=dict(functions=len(rows), windows=len(records),
                              bytes=sum(r['bytes'] for r in families.values()),
                              relocation_fields=sum(len(r['relocations']) for r in records)),
                  families=dict(sorted(families.items())), functions=rows, records=records)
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
    print(json.dumps(dict(**report['totals'], **report['families'])))


if __name__ == '__main__':
    main()
