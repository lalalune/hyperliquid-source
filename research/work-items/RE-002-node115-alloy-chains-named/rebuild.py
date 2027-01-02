#!/usr/bin/env python3
"""Rebuild alloy-chains 0.2.37 NamedChain::from_chain_id and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile the probe with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-l1map-ops, with the published-crate constant rules of
RE-002-node115-alloy-trie-genesis. from_chain_id is not generic: ThinLTO keeps it in the objects of the alloy_chains
crate, so those are scanned as well as the probe binary objects.
Every symbol in records.json starts with the name of the build that emitted it (only default).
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
# The chain ID table of alloy-chains, as the alloy_chains crate objects emit it.
CRATE = re.compile(r'12alloy_chains')
FAMILY = re.compile(r'10NamedChain13(from_chain_id)(?:\.llvm\.\d+)?$')
BUILDS = {'default': ''}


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
        for path in sorted(p for stem in (source.stem, 'alloy_chains') for p in sorted((Path(directory)/'release/deps').glob(stem+'-*.o'))):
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
    """NamedChain::from_chain_id."""
    return {f'{build}/{name}': entry for build in BUILDS for name, entry in scan(Path(directory)/build).items()}


def kind(symbol):
    """The first family word in the symbol names the function."""
    return {'from_chain_id': 'named_chain_from_chain_id'}[FAMILY.search(symbol)[1]]


def constant(obj, name):
    """As in the rows packet, plus two kinds of private constant that these functions use.

    A literal in a mergeable section (.rodata.cst16) has no symbol size and is cut to the entry size of its section.
    A table of function pointers (the bytes static vtable, a dyn Debug vtable) is kept as its bytes with the pointer
    slots zeroed and the portable name of each pointee (local for an unnamed private function); a slot that holds another vtable, as the
    supertrait slots of a dyn Error vtable do, keeps that vtable the same way. A panic Location inside a crates.io crate keeps the path from
    the crate directory on, without the version, so that it does not name this machine.
    """
    if name.startswith('.rodata._R'):
        return switch_constant(obj, name)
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


def switch_constant(obj, name):
    """A switch table of the function, as in RE-001-node115-alt-vote-ordering: each entry as an offset inside it."""
    section = next(s[2] for s in obj.symbols if s[0] == name and s[2])
    links = obj.relocations(section)
    function = name.removeprefix('.rodata.')
    if len(obj.content(section)) != 4*len(links) or any(
            r[0] != 4*i or r[1] != 2 or r[3] not in (function, '.text.'+function) for i, r in enumerate(links)):
        raise ValueError(f'{name} is not only switch tables')
    return dict(switch=[r[2] for r in links])


def describe(entry):
    """Cut each switch table out of its section, from the operand's offset to the next table."""
    code, out, table = describe_calls(entry)
    switches = [r for r in out if 'switch' in r.get('constant', ())]
    begins = sorted(set(r['addend']+4 for r in switches))
    for row in switches:
        words = row['constant']['switch']
        begin = row['addend']+4
        end = min([b for b in begins if b > begin], default=4*len(words))
        entries = [words[i]-(4*i-begin) for i in range(begin//4, end//4)]
        if begin % 4 or not entries or not all(0 < e < len(code) for e in entries):
            raise ValueError('A switch entry leaves its function')
        row['constant'] = dict(switch=entries)
    return code, out, table


def check_constant(target, start, row, address):
    want = row['constant']
    if 'switch' in want:
        found = struct.unpack(f'<{len(want['switch'])}i', target.read(address, 4*len(want['switch'])))
        if [address+word-start for word in found] != want['switch']:
            raise ValueError((hex(start), row['offset'], 'other switch table'))
        return dict(destination=hex(address), switch_entries=len(found))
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
describe_calls = rows.describe
rows.compile_probe, rows.functions, rows.kind = compile_probe, functions, kind
rows.describe = describe
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
