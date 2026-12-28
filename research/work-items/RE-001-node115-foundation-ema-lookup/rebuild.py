#!/usr/bin/env python3
"""Rebuild the moving-average row lookup and compare it with node #115 0x5a327a0.

Static only: the probe is compiled, never run, and the node is read as bytes.
`--build DIR` compiles with cargo into DIR first; `--write` refreshes records.json and bodies.bin from that build.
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

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_insert_rebuild',
                                              HERE.parent/'RE-001-node115-alt-l1map-insert/rebuild.py')
insert = importlib.util.module_from_spec(spec)
spec.loader.exec_module(insert)
START = 0x5a327a0
SEARCH = 0x57f8090  # binary search matched by RE-001-node115-alt-l1map-rows
PANIC = 0x1680e60  # core::panicking::panic
MESSAGE = b'assertion failed: self.denom > 0.'
LOCATION = ('base/src/ema_tracker.rs', 58, 13)


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=(16ema_lookup_probe|4base))', '', symbol))


def compile_probe(directory):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--', '-Ccodegen-units=16', '-Csave-temps'],
                   cwd=HERE, env=env, check=True)


def constant(objects, name):
    """Content of one private constant: raw bytes, or the path a panic location names."""
    obj = next(o for o in objects if any(s[0] == name and s[2] for s in o.symbols))
    _, _, section, value, size = next(s for s in obj.symbols if s[0] == name and s[2])
    data = obj.content(section)
    links = [r for r in obj.relocations(section) if r[0] == value]
    if not links:
        return dict(bytes=data[value:value+size].hex() if size else data[value:].hex())
    _, _, at, _ = next(s for s in obj.symbols if s[0] == links[0][3] and s[2])[1:]
    length, _, _ = struct.unpack_from('<QII', data, value+8)
    paths = obj.content(next(s for s in obj.symbols if s[0] == links[0][3] and s[2])[2])
    return dict(location=paths[at+links[0][2]:at+links[0][2]+length].decode())


def extract(directory):
    found = []
    # ThinLTO moves private constants of `base` into other objects, so all of them are searched.
    objects = [insert.Object(p) for p in sorted((Path(directory)/'release/deps').glob('*.o'))
               if p.read_bytes()[:4] == b'\x7fELF']
    for obj in objects:
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or portable(name) != '_RNv16ema_lookup_probe7project':
                continue
            code = bytearray(obj.content(section)[value:value+size])
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            defined = {s[0] for s in obj.symbols if s[1] == 2 and s[2]}
            rows = []
            for a, k, x, n in obj.relocations(section):
                if not value <= a < value+size:
                    continue
                row = dict(offset=a-value, kind=k, width=4, addend=x, symbol=portable(n))
                if k == 2 and n not in defined and not n.startswith('_R'):
                    row.update(symbol='constant', constant=constant(objects, n))
                code[a-value:a-value+4] = bytes(4)
                rows.append(row)
            found.append((bytes(code), rows, obj.content(table) if table else b''))
    if len(found) != 1:
        raise ValueError(f'{len(found)} bodies')
    return found[0]


def operand(target, body, row):
    """Resolve one field from the node bytes and check it against what the source names."""
    address = START+row['offset']+struct.unpack_from('<i', body, row['offset'])[0]-row['addend']
    symbol = row['symbol']
    if 'constant' in row:
        if 'bytes' in row['constant']:
            data = bytes.fromhex(row['constant']['bytes'])
            if data != MESSAGE or target.read(address, len(data)) != data:
                raise ValueError((row['offset'], 'other constant'))
            return dict(destination=hex(address), text=data.decode())
        size, line, column = struct.unpack('<QII', target.read(address+8, 16))
        path = target.read(target.relative[address], size).decode()
        if not row['constant']['location'].endswith('src/ema_tracker.rs') or not path.endswith(LOCATION[0]) \
                or (line, column) != LOCATION[1:]:
            raise ValueError((row['offset'], path, line, column))
        return dict(destination=hex(address), location=f'{LOCATION[0]}:{line}:{column}')
    found = insert.resolve(target, START, body, (row['offset'], row['kind'], row['addend'], symbol))
    if 'binary_search_by' in symbol and found != dict(destination=hex(SEARCH)):
        raise ValueError((row['offset'], symbol, found))
    if not symbol.startswith('_R') and found.get('imported', '').split('@')[0] != symbol:
        raise ValueError((row['offset'], symbol, found))
    if symbol.endswith('9panicking5panic') and found.get('destination') != hex(PANIC):
        raise ValueError((row['offset'], symbol, found))
    if 'text' in found or 'location' in found:
        raise ValueError((row['offset'], 'data where code is expected'))
    return found


def compare(target, code, rows, table, body=None):
    body = target.body(START) if body is None else body
    masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
        raise ValueError('The body differs outside its relocation fields')
    lsda = target.fdes[START]['lsda']
    if bool(lsda) != bool(table) or (table and target.read(lsda, len(table)) != table):
        raise ValueError('The exception table differs')
    operands, seen = [], {}
    for row in rows:
        found = operand(target, body, row)
        if 'constant' not in row and seen.setdefault(row['symbol'], found) != found:
            raise ValueError('One symbol goes to two places')
        operands.append(dict(offset=row['offset'], **found))
    return operands


def run(directory=None):
    target = insert.Target()
    if directory:
        code, rows, table = extract(directory)
    else:
        record, = json.loads((HERE/'records.json').read_bytes())['records']
        code, rows, table = ((HERE/'bodies.bin').read_bytes(), record['relocations'],
                             bytes.fromhex(record['exception_table']))
    operands = compare(target, code, rows, table)
    body = target.body(START)
    record = dict(start=START, end=START+len(body), source_offset=0, source_size=len(code),
                  target_body_sha256=sha256(body).hexdigest(), source_body_sha256=sha256(code).hexdigest(),
                  exception_table=table.hex(), relocations=rows, operands=operands)
    return dict(work_item=HERE.name, target='node115', target_sha256=insert.SHA, compiler='rustc 1.95.0',
                totals=dict(windows=1, bytes=len(body), relocation_fields=len(rows)), records=[record]), code


def main():
    directory = None
    if '--build' in sys.argv:
        directory = Path(sys.argv[sys.argv.index('--build')+1]).resolve()
        compile_probe(directory)
    report, code = run(directory)
    text = json.dumps(report, indent=1)+'\n'
    if '--write' in sys.argv and directory:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(code)
    elif text != (HERE/'records.json').read_text(encoding="utf-8") or code != (HERE/'bodies.bin').read_bytes():
        raise ValueError('The packet is stale')
    print(json.dumps(report['totals']))


if __name__ == '__main__':
    main()
