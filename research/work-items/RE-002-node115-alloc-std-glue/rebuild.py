#!/usr/bin/env python3
"""Rebuild std-only alloc glue (the collectors of a BTreeSet<String> of file names, the drop of a BTreeMap<u8, Box<dyn Any>>) and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile the probe with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-l1map-ops. Only the crate and the names differ.
The functions are alloc/core code instantiated for a closure of the probe crate; ThinLTO emits them in the probe binary's objects, which are the ones scanned.
Every symbol in records.json starts with the name of the build that emitted it (cgu32: -Ccodegen-units=32; cgu1: -Ccodegen-units=1).
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py')
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
# alloc/core functions monomorphised in the probe crate: Vec::from_iter, BTreeSet::from_iter and Map::fold for its closure,
# Filter::next for the --backup-logs filter, BTreeMap's Drop::drop, and the driftsort_main that BTreeMap::from_iter sorts its (u8, Box<dyn Any>) entries with.
CRATE = re.compile(r'20alloc_std_glue_probe')
FAMILY = re.compile(r'(6Filter|14driftsort_main|14spec_from_iter|8BTreeSet|3Map|8BTreeMap(?=.*4Drop4drop))')
BUILDS = {'cgu32': ' -Ccodegen-units=32', 'cgu1': ' -Ccodegen-units=1'}


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_', '', symbol))


def compile_probe(directory):
    for name, extra in BUILDS.items():
        env = {**os.environ, 'CARGO_TARGET_DIR': str(directory/name),
               'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'+extra}
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env, check=True)


def scan(directory):
    """Every compiled function of this crate in one build, with every distinct body kept.

    The shared scan of the ops packet drops a name that has two different bodies in two codegen units. Here the second
    and later bodies are kept under `name#2`, `name#3`, ordered by length and then by bytes.
    """
    bodies, objects = {}, []
    for source in sorted((HERE/'src/bin').glob('*.rs')):
        for path in sorted((Path(directory)/'release/deps').glob(source.stem+'-*.o')):
            if path.read_bytes()[:4] != b'\x7fELF':
                continue
            obj = rows.insert.Object(path)
            obj.others = objects
            objects.append(obj)
            for name, kind, section, value, size in obj.symbols:
                if kind != 2 or not section or size < rows.MINIMUM or not CRATE.search(name) or not FAMILY.search(name):
                    continue
                code = obj.content(section)[value:value+size]
                links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
                table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
                bodies.setdefault(portable(name), {}).setdefault(code, (code, links, obj.content(table) if table else b'', obj))
    found = {}
    for name, entries in bodies.items():
        for i, code in enumerate(sorted(entries, key=lambda c: (len(c), c))):
            found[name+(f'#{i+1}' if i else '')] = entries[code]
    return found


def functions(directory):
    """The collectors of the file-name set and the BTreeMap drop."""
    return {f'{build}/{name}': entry for build in BUILDS for name, entry in scan(Path(directory)/build).items()}


def kind(symbol):
    """The first family word in the symbol names the function (the function path comes before its type arguments)."""
    return {'6Filter': 'filter_next', '14driftsort_main': 'driftsort_main', '14spec_from_iter': 'vec_from_iter', '8BTreeSet': 'btreeset_from_iter', '3Map': 'map_fold', '8BTreeMap': 'btreemap_drop'}[FAMILY.search(symbol)[1]]


def constant(obj, name):
    """As in the rows packet, plus two kinds of private constant that these functions use.

    A literal in a mergeable section (.rodata.cst16) has no symbol size and is cut to the entry size of its section.
    A table of function pointers (the bytes static vtable, a dyn Debug vtable) is kept as its bytes with the pointer
    slots zeroed and the portable name of each pointee (local for an unnamed private function); a slot that holds another vtable, as the
    supertrait slots of a dyn Error vtable do, keeps that vtable the same way. A panic Location inside a crates.io crate keeps the path from
    the crate directory on, without the version, so that it does not name this machine.
    """
    holder = next((o for o in (obj, *obj.others) if any(s[0] == name and s[2] for s in o.symbols)), None)
    if holder is None:
        raise ValueError(f'No object defines {name}')
    _, _, section, value, size = next(s for s in holder.symbols if s[0] == name and s[2])
    data = holder.content(section)[value:value+size] if size else holder.content(section)[value:]
    merged = re.search(r'\.cst(\d+)', holder.names[section])
    if not size and merged:
        data = data[:int(merged[1])]
    links = [r for r in holder.relocations(section) if value <= r[0] < value+len(data)]
    if not links:
        return dict(bytes=data.hex())
    functions = {x[0] for o in (holder, *holder.others) for x in o.symbols if x[1] == 2}
    if links and all(k == 1 and a == 0 for _, k, a, _ in links) and any(n in functions for _, _, _, n in links):
        blank = bytearray(data)
        pointers = []
        for at, _, _, n in links:
            blank[at-value:at-value+8] = bytes(8)
            if n in functions:
                pointers.append(dict(offset=at-value, symbol=portable(n) if n.startswith('_R') else 'local'))
            else:
                pointers.append(dict(offset=at-value, table=constant(holder, n)))
        return dict(bytes=bytes(blank).hex(), pointers=pointers)
    if len(links) == 1 and links[0][0] == value and len(data) == 24:
        text = next(s for s in holder.symbols if s[0] == links[0][3] and s[2])
        length, line, column = struct.unpack_from('<QII', data, 8)
        begin = text[3]+links[0][2]
        path = holder.content(text[2])[begin:begin+length].decode()
        crate = re.search(r'/registry/src/[^/]+/([A-Za-z0-9_-]+?)-\d+\.\d+\.\d+[^/]*/(.*)$', path)
        if crate:
            return dict(path=f'{crate[1]}/{crate[2]}', line=line, column=column, crate=True)
    return shared_constant(obj, name)


def check_constant(target, start, row, address):
    want = row['constant']
    if 'pointers' in want:
        data = bytearray(target.read(address, len(want['bytes'])//2))
        pointees = []
        for slot in want['pointers']:
            pointee = target.relative.get(address+slot['offset'])
            if 'table' in slot and pointee is not None:
                check_constant(target, start, dict(offset=row['offset'], constant=slot['table']), pointee)
            elif pointee is None or pointee not in target.fdes:
                raise ValueError((hex(start), row['offset'], 'vtable slot is not a function start', slot))
            pointees.append(hex(pointee))
            data[slot['offset']:slot['offset']+8] = bytes(8)
        if bytes(data).hex() != want['bytes']:
            raise ValueError((hex(start), row['offset'], 'other vtable'))
        return dict(destination=hex(address), bytes=len(data), pointees=pointees)
    if want.get('crate'):
        size, line, column = struct.unpack('<QII', target.read(address+8, 16))
        path = target.read(target.relative[address], size).decode()
        if not path.endswith('/'+want['path']) or (line, column) != (want['line'], want['column']):
            raise ValueError((hex(start), row['offset'], path, line, column, want))
        return dict(destination=hex(address), location=f"{want['path']}:{line}:{column}")
    return shared_check_constant(target, start, row, address)


shared_constant, shared_check_constant = rows.constant, rows.check_constant
rows.constant, rows.check_constant = constant, check_constant


ops.HERE = rows.HERE = HERE
ops.portable = rows.portable = portable
rows.compile_probe, rows.functions, rows.kind = compile_probe, functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare


# Core statics reached through a GOT slot. The shared resolver accepts a GOT slot only when it points at a function or an
# import; core's char::is_whitespace table is data. Its 256 bytes, as rustc 1.95.0's libcore defines them (copied from
# the probe binary), must equal the bytes the node's slot points at.
CORE_STATICS = {'_RNvNtNtNt4core7unicode12unicode_data11white_space14WHITESPACE_MAP': (
    '020202020202020202020200000000000000000000000000000000000000000000000000000000000202000000000002'
    '000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002'
    '000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000'
    '000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000'
    '000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '00000000000000000000000000000000'
)}
shared_resolve = insert.resolve


def resolve(target, start, body, row):
    offset, kind, addend, symbol = row
    static = next((name for name in CORE_STATICS if portable(symbol) == name), None)
    if kind != 9 or static is None:
        return shared_resolve(target, start, body, row)
    slot = start+offset+struct.unpack_from('<i', body, offset)[0]-addend
    destination = target.relative[slot]
    want = bytes.fromhex(''.join(CORE_STATICS[static]))
    if target.read(destination, len(want)) != want:
        raise ValueError((hex(start), offset, symbol, 'other static bytes'))
    return dict(slot=hex(slot), destination=hex(destination), static=static, bytes=len(want))


insert.resolve = resolve

if __name__ == '__main__':
    rows.main()
