#!/usr/bin/env python3
"""Rebuild the per-key latency check and compare it with node #115 0x5a30130.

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
START = 0x5a30130
FUNCTION = r'_RNvCs\w+_20latency_status_probe8classify'
# name: (source symbol, relocation type, operand address, linked function)
FUNCTIONS = {
    'memcmp': ('memcmp', 9, 0x64dfb50, None),
    'binary search': (r'_RINv.*8VecDeque.*16binary_search_by.*6l1_map.*3get.*', 4, 0x57f8090, None),
    'anyhow::Error display': (r'_RNvXs1i_.*3fmtRNt.*6anyhow5Error.*7Display3fmt.*', 2, 0x4e395b0, None),
    'LimitedDisplay': (r'_RNvXs_.*15limited_display.*14LimitedDisplay.*9Arguments.*7Display3fmt.*', 2, 0x582a220, None),
    'report': (r'_RNvNt\w+_6report8boundary6report|_RNvCs\w+_6report6report', 9, 0x64e0b18, 0x150b310),
    'signed_duration_since': (r'_RNvMNt.*6chrono.*13NaiveDateTime21signed_duration_since', 9, 0x64e0fc0, 0x162a290),
    'core::panicking::panic': (r'_RNvNt\w+_4core9panicking5panic', 9, 0x64df730, 0x1680e60),
}
# panic and caller locations: source path suffix, node path and position
LOCATIONS = {
    'ema_tracker.rs': ('base/src/ema_tracker.rs', 58, 13),
    'file_mod_time_tracker.rs': ('base/src/file_mod_time_tracker.rs', 62, 13),
}


def compile_probe(directory):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--', '-Ccodegen-units=16', '-Csave-temps'],
                   cwd=HERE, env=env, check=True)


def constant(objects, home, name):
    """One private constant: its bytes, or the file that a location names."""
    # Local names repeat between objects, so the object with the reference comes first.
    obj = next(o for o in (home, *objects) if any(s[0] == name and s[2] for s in o.symbols))
    _, _, section, value, size = next(s for s in obj.symbols if s[0] == name and s[2])
    data = obj.content(section)
    links = [r for r in obj.relocations(section) if r[0] == value]
    if not links:
        if not size:
            size = int(re.search(r'\.(?:cst|str\S*\.)(\d+)', obj.names[section])[1])
        return dict(bytes=data[value:value+size].hex())
    target = next(s for s in obj.symbols if s[0] == links[0][3] and s[2])
    length, = struct.unpack_from('<Q', data, value+8)
    begin = target[3]+links[0][2]
    return dict(file=Path(obj.content(target[2])[begin:begin+length].decode()).name)


def extract(directory):
    # ThinLTO moves private constants of `base` into other objects, so all of them are searched.
    objects = [insert.Object(p) for p in sorted((Path(directory)/'release/deps').glob('*.o'))
               if p.read_bytes()[:4] == b'\x7fELF']
    found = []
    for obj in objects:
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or not re.fullmatch(FUNCTION, name):
                continue
            code = bytearray(obj.content(section)[value:value+size])
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            rows = []
            for a, k, x, n in obj.relocations(section):
                if not value <= a < value+size:
                    continue
                row = dict(offset=a-value, kind=k, width=4, addend=x)
                names = [p for p, f in FUNCTIONS.items() if re.fullmatch(f[0], re.sub(r'\.llvm\.\d+$', '', n))]
                if names:
                    row['function'], = names
                else:
                    row['constant'] = constant(objects, obj, n)
                code[a-value:a-value+4] = bytes(4)
                rows.append(row)
            found.append((bytes(code), rows, obj.content(table) if table else b''))
    if len(found) != 1:
        raise ValueError(f'{len(found)} bodies')
    return found[0]


def operand(target, body, row):
    """Resolve one field from the node bytes and check it against what the source names."""
    address = START+row['offset']+struct.unpack_from('<i', body, row['offset'])[0]-row['addend']
    if 'function' in row:
        _, kind, want, linked = FUNCTIONS[row['function']]
        if (row['kind'], address) != (kind, want):
            raise ValueError((row['offset'], row['function'], hex(address)))
        if row['function'] == 'memcmp':
            if target.imports[address].split('@')[0] != 'memcmp':
                raise ValueError((row['offset'], target.imports[address]))
            return dict(slot=hex(address), imported='memcmp')
        if kind == 9:
            if target.relative[address] != linked or linked not in target.fdes:
                raise ValueError((row['offset'], row['function'], hex(target.relative[address])))
            return dict(slot=hex(address), destination=hex(linked))
        if address not in target.fdes:
            raise ValueError((row['offset'], row['function'], hex(address)))
        return dict(destination=hex(address))
    if row['kind'] != 2:
        raise ValueError((row['offset'], row['kind']))
    if 'bytes' in row['constant']:
        data = bytes.fromhex(row['constant']['bytes'])
        if not data or target.read(address, len(data)) != data:
            raise ValueError((row['offset'], 'other constant'))
        return dict(destination=hex(address), bytes=len(data))
    want = LOCATIONS[row['constant']['file']]
    size, line, column = struct.unpack('<QII', target.read(address+8, 16))
    path = target.read(target.relative[address], size).decode()
    if not path.endswith(want[0]) or (line, column) != want[1:]:
        raise ValueError((row['offset'], path, line, column))
    return dict(destination=hex(address), location=f'{want[0]}:{line}:{column}')


def compare(target, code, rows, table, body=None):
    body = target.body(START) if body is None else body
    masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
        raise ValueError('The body differs outside its relocation fields')
    lsda = target.fdes[START]['lsda']
    if bool(lsda) != bool(table) or (table and target.read(lsda, len(table)) != table):
        raise ValueError('The exception table differs')
    return [dict(offset=row['offset'], **operand(target, body, row)) for row in rows]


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
