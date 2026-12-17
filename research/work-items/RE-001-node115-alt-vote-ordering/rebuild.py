#!/usr/bin/env python3
"""Rebuild the derived ordering of the vote and outcome actions and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the one of RE-001-node115-alt-l1map-ops, plus a check of every switch table entry.
"""
import importlib.util
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_ops_rebuild', HERE.parent/'RE-001-node115-alt-l1map-ops/rebuild.py')
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
scan, describe_calls = ops.functions, ops.describe
describe_constant, check_bytes = rows.constant, rows.check_constant


def strip_crates(symbol, crates):
    """Drop the path-dependent hashes of these crates and the ThinLTO promotion suffix.

    A back-reference is a byte offset into the name, so it moves with the length of a hash. Here it counts only the
    bytes that are neither in a dropped hash nor in another back-reference.
    """
    symbol = re.sub(r'\.llvm\.\d+', '', symbol)
    digits = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    parts = re.compile(rf'(?P<hash>Cs[0-9A-Za-z]+_(?=\d+(?:{crates})))|B(?P<at>[0-9A-Za-z]{{0,3}})_')
    spans = [m.span() for m in parts.finditer(symbol)]

    def replace(match):
        if match['hash']:
            return ''
        offset = 2
        if match['at']:
            value = 0
            for digit in match['at']:
                value = value*62+digits.index(digit)
            offset = value+3
        if offset >= match.start():
            return match[0]
        return f'B{offset-sum(b-a for a, b in spans if b <= offset)}_'

    return parts.sub(replace, symbol)


def portable(symbol):
    return strip_crates(symbol, 'vote_ordering|base_types')


def functions(directory):
    """Functions that mention this crate; the binary also links the standard library's own objects."""
    return {name: entry for name, entry in scan(directory).items() if '13vote_ordering' in name}


def constant(obj, name):
    """Describe a function's switch tables by section offset: each entry as an offset inside the function."""
    if not name.startswith('.rodata._R'):
        return describe_constant(obj, name)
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
    begins = sorted({r['addend']+4 for r in switches})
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
    want = row['constant'].get('switch')
    if want is None:
        return check_bytes(target, start, row, address)
    found = struct.unpack(f'<{len(want)}i', target.read(address, 4*len(want)))
    if [address+word-start for word in found] != want:
        raise ValueError((hex(start), row['offset'], 'other switch table'))
    return dict(destination=hex(address), switch_entries=len(want))


def kind(symbol):
    """Name the trait method, or the standard-library function that drives it: the last known name in the symbol."""
    if '13chaining_impl' in symbol:
        return 'chaining_impl'
    names = 'equal_same_length partial_compare chaining_impl partial_cmp cmp eq iter'.split()
    last = max((m.start(), name) for name in names for m in re.finditer(rf'(?<!\d){len(name)}{name}', symbol))
    return 'map_iter' if last[1] == 'iter' else last[1]


ops.HERE = rows.HERE = HERE
ops.portable = rows.portable = portable
rows.constant, rows.check_constant = constant, check_constant
rows.functions, rows.describe, rows.kind = functions, describe, kind
rows.MINIMUM = 100
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == '__main__':
    rows.main()
