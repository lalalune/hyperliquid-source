#!/usr/bin/env python3
"""Export the monomorphic shlex tables and REVM strings without a node input."""
from pathlib import Path
import hashlib
import json
import struct
import sys

sys.path.insert(0, 'tools')
import unwind_compare_115 as uc

require = uc.require


def encoded(data):
    return (json.dumps(data, indent=2, sort_keys=True) + '\n').encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(image, section, va, length):
    at = image._offset(section, va)
    seg = image.secs[section]
    require(0 <= length and at + length <= seg['offset'] + seg['size'], 'section extent')
    return image.data[at:at + length]


def target(body, start, at):
    return start + at + 4 + struct.unpack_from('<i', body, at)[0]


def relas(image):
    sec = image.secs['.rela.dyn']
    offset, size = sec['offset'], sec['size']
    entries = {}
    for at in range(offset, offset + size, 24):
        va, info, addend = struct.unpack_from('<QQq', image.data, at)
        require(va not in entries, 'duplicate dynamic field')
        entries[va] = (at, info, addend)
    return entries


def relocate(obj, index):
    return {at: dict(kind=kind, addend=addend, symbol=obj.symbol(sym))
            for at, (kind, sym, addend) in sorted(obj.relocations(index).items())}


def child(obj, index, at, expected):
    kind, symbol, addend = obj.relocations(index)[at]
    _, _, section, pos, _ = obj.syms[symbol]
    require(section > 0 and pos == 0 and (kind, addend) == expected, 'child section relocation')
    return section


def capture(folder, selected):
    image = uc.Image((folder / 'probe').read_bytes())
    pointers = {slot: add for slot, (_, info, add) in relas(image).items() if info == 8}
    funcs = {}
    for path in sorted(folder.glob('probe.*.rcgu.o')):
        if path.name.split('.')[1] not in ('probe', 'anyhow', 'shlex'):
            continue
        obj = uc.Object(path.read_bytes())
        for names, i, at, n in obj.functions():
            for name in names:
                funcs.setdefault(name, []).append((obj, i, at, n))

    def unique(token):
        name, = [n for n in funcs if token in n]
        return name

    def function(name):
        (obj, index, at, length), = funcs[name]
        raw, mask = obj.body(index, at, length)
        require(not at and raw == obj.section(index), 'function section')
        addr = image.symbols[name]
        linked = image.body(addr, length)
        require(image.fdes[addr]['end'] == addr + length and uc.same_code(raw, mask, linked),
                'linked function extent or body')
        refs = relocate(obj, index)
        require(tuple((off, 4) for off in refs) == mask, 'unexpected code relaxation')
        return dict(symbol=name, object=raw.hex(), fields=refs, linked_va=addr, linked=linked.hex())

    def object_of(name):
        (obj, index, _, _), = funcs[name]
        return obj, index

    def destination(row, at):
        return target(bytes.fromhex(row['linked']), row['linked_va'], at)

    construct = unique('anyhow..Error$GT$9construct')
    ctor = function(construct)
    obj, index = object_of(construct)
    table = child(obj, index, 8, (2, -4))
    entries = relocate(obj, table)
    require(obj.section(table) == bytes(48) and list(entries) == list(range(0, 48, 8)), 'constructor table')
    accessor = {role: entries[at]['symbol'] for at, role in ((8, 'borrow'), (16, 'boxed'))}
    drop = unique('drop_in_place$LT$anyhow..error..ErrorImpl$LT$shlex..QuoteError')
    lazy = function(drop)['fields'][11]['symbol']
    require('LazyLock' in lazy and ctor['fields'][134]['symbol'] == lazy, 'shared LazyLock symbol')
    if not selected:
        return dict(default_allocator_lazy_lock=function(lazy))
    code = dict(constructor=ctor, lazy=function(lazy), drop=function(drop))
    require(destination(ctor, 134) == destination(code['drop'], 11) == code['lazy']['linked_va'],
            'linked LazyLock edge')
    tables = {}
    for role, slot, rip in [('borrow', 8, 7), ('boxed', 16, 6)]:
        symbol = accessor[role]
        fun = function(symbol)
        code[role] = fun
        require(pointers[destination(ctor, 8) + slot] == fun['linked_va'], 'accessor edge')
        obj, index = object_of(symbol)
        parent = child(obj, index, rip, (2, -4))
        sub = child(obj, parent, 40, (1, 0))
        outer, raw = obj.section(parent), obj.section(sub)
        require(len(outer) == 88 and len(raw) == 32 and outer[:24] == raw[:24], 'trait record extent')
        parent_refs, refs = relocate(obj, parent), relocate(obj, sub)
        require(list(refs) == ([24] if role == 'borrow' else [0, 24]), 'Display slot inventory')
        outer_address = destination(fun, rip)
        va = pointers[outer_address + 40]
        require(va + len(raw) == outer_address and read(image, '.data.rel.ro', va, len(raw)) == raw,
                'linked Display placement')
        require([i for i in range(len(raw)) if va + i in pointers] == list(refs), 'linked relocation set')
        for off, field in refs.items():
            corresponding = 32 if off == 24 else 0
            require((field['kind'], field['addend']) == (1, 0) and field == parent_refs[corresponding],
                    'Error and Display method symbols')
            method = field['symbol']
            require(image.symbols[method] == pointers[va + off] == pointers[outer_address + corresponding],
                    'linked method pair')
            if off:
                code[role + '_display'] = function(method)
            else:
                require(method == drop, 'specialized drop')
        tables[role] = dict(parent=outer.hex(), parent_fields=parent_refs, parent_va=outer_address,
                            object=raw.hex(), fields=refs, linked_va=va)
    shlex = code['borrow_display']
    obj, index = object_of(shlex['symbol'])
    literal = obj.section(child(obj, index, 14, (2, -4)))
    require(read(image, '.rodata', destination(shlex, 14), len(literal)) == literal, 'shlex message')
    eip = function(unique('..Eip7702DecodeError$u20$as$u20$core..fmt..Display'))
    obj, index = object_of(eip['symbol'])
    lengths = obj.section(child(obj, index, 6, (2, -4)))
    table = child(obj, index, 17, (2, -4))
    offsets = obj.section(table)
    require(len(lengths) == 24 and offsets == bytes(12), 'decoder table shape')
    base = destination(eip, 17)
    require(read(image, '.rodata', destination(eip, 6), 24) == lengths, 'linked length vector')
    strings = []
    for i, length in enumerate(struct.unpack('<3Q', lengths)):
        section = child(obj, table, 4*i, (2, 4*i))
        raw = obj.section(section)
        require(len(raw) == length and not obj.relocations(section), 'exact string section')
        pointer = base + struct.unpack('<i', read(image, '.rodata', base + 4*i, 4))[0]
        require(read(image, '.rodata', pointer, length) == raw, 'linked diagnostic')
        strings.append(dict(section=obj.section_name(section), object=raw.hex(), linked_va=pointer))
    return dict(code=code, tables=tables, display_message=literal.decode(),
                decoder=dict(function=eip, lengths=lengths.hex(), table=offsets.hex(),
                             entries=relocate(obj, table), strings=strings),
                source_sha256=digest((folder / 'decode.rs').read_bytes()))


if __name__ == '__main__':
    d = Path(sys.argv[1])
    rows = capture(d / 'selected', True)
    rows.update(capture(d / 'control', False))
    sys.stdout.buffer.write(encoded(rows))
