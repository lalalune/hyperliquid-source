#!/usr/bin/env python3
"""Rebuild the L1Map::insert layouts and compare each body with its node #115 windows.

Static only: the probe is compiled, never run, and the node is read as bytes.
`--build DIR` compiles with cargo into DIR first; `--write` refreshes records.json and bodies.bin from that
build. Without `--build` the stored bodies are compared with the target again.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'tools'))
from fde_extents import fde_extents  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
UNWIND_RESUME = 0x63f0a50
LOCATION = ('base/src/l1_map/entry.rs', 64, 17)
# layout: (key, value, windows compared, windows already registered by another packet)
LAYOUTS = {
    'u64_u64': ('u64', 'u64', [0x2dc3ef0, 0x3cd95b0, 0x3cdc4e0, 0x3cde300, 0x3cdfaa0, 0x4dd5560], []),
    'u64_f64': ('u64', 'f64', [], [0x2dbeb50, 0x2dc13a0, 0x4dcf640]),
    'u64_opt_u64': ('u64', 'Option<u64>', [0x2dbefa0, 0x2dc1c50, 0x4dd0660, 0x4dd3d10], []),
    'u64_nonzero': ('u64', 'NonZeroU64', [0x2dc5890, 0x3ce0680, 0x4dd4180], []),
    'u64_three': ('u64', 'Three', [0x2dc5cd0, 0x4dd65e0], []),
    'u64_b20': ('u64', '[u8; 20]', [0x3cdc920], []),
    'u64_b32': ('u64', '[u8; 32]', [0x4dce8b0, 0x4dd45c0], []),
    'u64_q16': ('u64', '[u32; 4]', [0x2dc25d0, 0x2dc9370, 0x3ce4400, 0x4dd6150, 0x4dd9640], []),
    'u64_w3': ('u64', '[u64; 3]', [0x3cdcdb0], []),
    'u64_w9': ('u64', '[u64; 9]', [0x3ce39d0], []),
    'u64_opt_w3': ('u64', 'Option<[u64; 3]>', [0x3cdd240], []),
    'u64_tag176': ('u64', 'Pair<Option<u64>, [u64; 20]>', [0x2dc3900, 0x4dd2ca0], []),
    'u64_flag88': ('u64', 'Pair<u64, Pair<bool, [u64; 9]>>', [0x4dd4a50, 0x4dda630], []),
    'u64_flag104': ('u64', 'Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>', [0x4dd1790, 0x4dd7800], []),
    'a20_bool': ('[u8; 20]', 'bool', [0x3cd99f0], []),
    'a20_u64': ('[u8; 20]', 'u64', [0x2dc89a0], []),
    'a20_u64_bool': ('[u8; 20]', '(u64, bool)', [0x2dc20c0], []),
    'a20_w9': ('[u8; 20]', '[u64; 9]', [0x2dc0820, 0x2dc4720], []),
    'a20_tag64': ('[u8; 20]', 'Pair<Option<u32>, [u64; 7]>', [0x3cd8e70], []),
    'a20_role': ('[u8; 20]', 'AddressChoice', [0x3ce1080], []),
    'a20_nz24': ('[u8; 20]', 'Pair<NonZeroU64, [u64; 2]>', [0x3ce27c0], []),
    'a20_nz12': ('[u8; 20]', 'Pair<NonZeroU32, [u32; 2]>', [0x3ce3ee0], []),
    'a32_w9': ('[u8; 32]', '[u64; 9]', [0x2dc0df0, 0x3cddd50], []),
}


class Target:
    def __init__(self):
        self.data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        if sha256(self.data).hexdigest() != SHA:
            raise ValueError('Target digest mismatch')
        self.fdes = {r['start']: r for r in fde_extents(self.data)[1]}
        at, = struct.unpack_from('<Q', self.data, 0x28)
        size, count = struct.unpack_from('<HH', self.data, 0x3a)
        self.relative = {}
        self.imports = {}
        heads = [struct.unpack_from('<IIQQQQIIQQ', self.data, at+i*size) for i in range(count)]
        for head in heads:
            if head[1] != 4:
                continue
            symbols, strings = heads[head[6]], heads[heads[head[6]][6]]
            for i in range(head[4], head[4]+head[5], 24):
                slot, info, addend = struct.unpack_from('<QQq', self.data, i)
                if info & 0xffffffff == 8:
                    self.relative[slot] = addend
                elif info >> 32:
                    name, = struct.unpack_from('<I', self.data, symbols[4]+24*(info >> 32))
                    begin = strings[4]+name
                    self.imports[slot] = self.data[begin:self.data.index(b'\0', begin)].decode()

    def offset(self, address):
        for i in range(struct.unpack_from('<H', self.data, 0x38)[0]):
            kind, _, offset, start, _, size = struct.unpack_from('<IIQQQQ', self.data, 64+56*i)
            if kind == 1 and start <= address < start+size:
                return offset+address-start
        raise ValueError(hex(address))

    def read(self, address, size):
        at = self.offset(address)
        return self.data[at:at+size]

    def body(self, start):
        return self.read(start, self.fdes[start]['end']-start)

    def plt_import(self, address):
        stub = self.read(address, 6)
        return self.imports.get(address+6+struct.unpack_from('<i', stub, 2)[0]) if stub[:2] == b'\xff\x25' else None


class Object:
    """Sections, symbols and relocations of one ELF64 object file."""
    def __init__(self, path):
        self.data = path.read_bytes()
        at, = struct.unpack_from('<Q', self.data, 0x28)
        size, count, names = struct.unpack_from('<HHH', self.data, 0x3a)
        self.heads = [struct.unpack_from('<IIQQQQIIQQ', self.data, at+i*size) for i in range(count)]
        self.names = [self.text(self.heads[names], h[0]) for h in self.heads]
        table = next(h for h in self.heads if h[1] == 2)
        strings = self.heads[table[6]]
        self.symbols = []
        for i in range(table[4], table[4]+table[5], 24):
            name, info, _, section, value, length = struct.unpack_from('<IBBHQQ', self.data, i)
            self.symbols.append((self.text(strings, name) if name else self.names[section] if section < count else '',
                                 info & 15, section, value, length))

    def text(self, head, at):
        begin = head[4]+at
        return self.data[begin:self.data.index(b'\0', begin)].decode()

    def content(self, section):
        head = self.heads[section]
        return self.data[head[4]:head[4]+head[5]]

    def relocations(self, section):
        rows = []
        for head in self.heads:
            if head[1] == 4 and head[7] == section:
                for i in range(head[4], head[4]+head[5], 24):
                    offset, info, addend = struct.unpack_from('<QQq', self.data, i)
                    rows.append((offset, info & 0xffffffff, addend, self.symbols[info >> 32][0]))
        return sorted(rows)


def compile_probe(directory):
    env = {**os.environ, 'CARGO_TARGET_DIR': str(directory), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--target', 'x86_64-unknown-linux-gnu', '--', '-Ccodegen-units=16', '-Csave-temps'],
                   cwd=HERE, env=env, check=True)


def portable(symbol):
    """Drop the probe crate's path-dependent disambiguator and the ThinLTO promotion suffix."""
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=18l1map_insert_probe)', '', symbol))


def extract(directory):
    """Follow each layout function to the one L1Map::insert symbol it calls and return that function."""
    functions = {}
    for path in sorted((Path(directory)/'x86_64-unknown-linux-gnu/release/deps').glob('l1map_insert_probe-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        obj = Object(path)
        for name, kind, section, value, size in obj.symbols:
            if kind == 2 and section:
                code = obj.content(section)[value:value+size]
                rows = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
                table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
                functions.setdefault(name, []).append((code, rows, obj.content(table) if table else b''))
    found = {}
    for layout in LAYOUTS:
        caller = [n for n in functions if n.endswith(f'18l1map_insert_probe{len(layout)}{layout}')]
        if len(caller) != 1:
            raise ValueError((layout, caller))
        callees = {n for _, rows, _ in functions[caller[0]] for _, _, _, n in rows if re.search('5L1Map.*6insertB', n)}
        if len(callees) != 1 or len(functions[min(callees)]) != 1:
            raise ValueError((layout, callees))
        name, = callees
        code, rows, table = functions[name][0]
        found[layout] = (portable(name), code, [(a, k, x, portable(n)) for a, k, x, n in rows], table)
    return found


def resolve(target, start, body, row):
    """Classify one operand from the node bytes. Anything the source symbol does not allow is an error."""
    offset, kind, addend, symbol = row
    address = start+offset+struct.unpack_from('<i', body, offset)[0]-addend
    if kind == 9:
        if address in target.imports:
            if not symbol.endswith(target.imports[address].split('@')[0]):
                raise ValueError((hex(start), offset, symbol, target.imports[address]))
            return dict(slot=hex(address), imported=target.imports[address])
        destination = target.relative[address]
        if destination not in target.fdes:
            raise ValueError((hex(start), offset, symbol, hex(destination)))
        return dict(slot=hex(address), destination=hex(destination))
    if kind == 4 or (kind == 2 and address in target.fdes):
        if symbol == '_Unwind_Resume':
            if address != UNWIND_RESUME or target.plt_import(address) != symbol:
                raise ValueError((hex(start), offset, hex(address)))
            return dict(destination=hex(address), imported=symbol)
        if address not in target.fdes:
            raise ValueError((hex(start), offset, symbol, hex(address)))
        return dict(destination=hex(address))
    if kind != 2:
        raise ValueError((hex(start), offset, kind))
    if target.read(address, 20) == b'Out of bounds access':
        return dict(destination=hex(address), text='Out of bounds access')
    length, line, column = struct.unpack('<QII', target.read(address+8, 16))
    path = target.read(target.relative[address], length).decode()
    if not path.endswith(LOCATION[0]) or (line, column) != LOCATION[1:]:
        raise ValueError((hex(start), offset, path, line, column))
    return dict(destination=hex(address), location=f'{LOCATION[0]}:{line}:{column}')


def compare(target, start, code, rows, table):
    body = target.body(start)
    masked = {i for r in rows for i in range(r[0], r[0]+4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
        raise ValueError(f'{start:#x} differs outside its relocation fields')
    lsda = target.fdes[start]['lsda']
    if bool(lsda) != bool(table) or (table and target.read(lsda, len(table)) != table):
        raise ValueError(f'{start:#x} has another exception table')
    operands, seen = [], {}
    for row in rows:
        found = resolve(target, start, body, row)
        if seen.setdefault((row[3], row[2]), found) != found:
            raise ValueError(f'{start:#x} sends one symbol to two places')
        operands.append(dict(offset=row[0], symbol=row[3], **found))
    return body, operands


def run(directory=None):
    target = Target()
    stored = (HERE/'bodies.bin').read_bytes() if directory is None else None
    old = json.loads((HERE/'records.json').read_bytes()) if directory is None else None
    built = extract(directory) if directory else {
        r['layout']: (r['symbol'], stored[r['source_offset']:r['source_offset']+r['length']],
                      [(x['offset'], x['kind'], x['addend'], x['symbol']) for x in r['source_relocations']],
                      bytes.fromhex(r['exception_table'])) for r in old['layouts']}
    layouts, records, blob = [], [], b''
    for layout, (key, value, windows, controls) in LAYOUTS.items():
        symbol, code, rows, table = built[layout]
        at = len(blob)
        code = bytearray(code)
        for row in rows:
            code[row[0]:row[0]+4] = bytes(4)
        code = bytes(code)
        blob += code
        layouts.append(dict(layout=layout, key=key, value=value, symbol=symbol, length=len(code), source_offset=at,
                            controls=[hex(c) for c in controls], exception_table=table.hex(),
                            source_relocations=[dict(offset=a, kind=k, addend=x, symbol=n) for a, k, x, n in rows]))
        for start in windows+controls:
            body, operands = compare(target, start, code, rows, table)
            if start in controls:
                continue
            records.append(dict(start=start, end=start+len(body), layout=layout, source_offset=at,
                                target_body_sha256=sha256(body).hexdigest(), source_body_sha256=sha256(code).hexdigest(),
                                relocations=[dict(offset=a, kind=k, width=4, addend=x) for a, k, x, _ in rows],
                                operands=operands))
    records.sort(key=lambda r: r['start'])
    report = dict(work_item=HERE.name, target='node115', target_sha256=SHA, compiler='rustc 1.95.0',
                  totals=dict(layouts=len(layouts), windows=len(records),
                              bytes=sum(r['end']-r['start'] for r in records),
                              relocation_fields=sum(len(r['relocations']) for r in records)),
                  layouts=layouts, records=records)
    return report, blob


def main():
    directory = None
    if '--build' in sys.argv:
        directory = Path(sys.argv[sys.argv.index('--build')+1]).resolve()
        compile_probe(directory)
    report, blob = run(directory)
    text = json.dumps(report, indent=1)+'\n'
    if '--write' in sys.argv:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    elif text != (HERE/'records.json').read_text(encoding="utf-8") or blob != (HERE/'bodies.bin').read_bytes():
        raise ValueError('The packet is stale')
    print(json.dumps(report['totals']))


if __name__ == '__main__':
    main()
