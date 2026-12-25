#!/usr/bin/env python3
"""Capture Rust object inputs and a linked cross-check. This step never opens the node."""
from pathlib import Path
import hashlib
import json
import struct
import sys

sys.path.insert(0, 'tools')
import unwind_compare_115 as uc

WIRE = 'From$LT$uses..TransactionSignedWire$GT$'
require = uc.require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(elf, name):
    s = elf.secs[name]
    return elf.data[s['offset']:s['offset'] + s['size']]


def read(elf, name, address, length):
    at = elf._offset(name, address)
    info = elf.secs[name]
    require(at + length <= info['offset'] + info['size'], 'truncated ' + name)
    return elf.data[at:at + length]


def resolve(body, base, offset):
    return base + offset + 4 + struct.unpack_from('<i', body, offset)[0]


def relocations(obj, section_index):
    result = []
    for at, (kind, index, add) in sorted(obj.relocations(section_index).items()):
        result.append(dict(offset=at, kind=kind, width=8 if kind in uc.WIDE else 4,
                           object_symbol=obj.symbol(index), addend=add))
    return result


def image_refs(elf):
    """Read R_RELATIVE, R_GLOB_DAT and PLT JUMP_SLOT separately."""
    dynamic = [name for name, _, _ in elf._symtab('.dynsym', '.dynstr')]
    relative, imports, plt = {}, {}, {}
    for slot, info, add in struct.iter_unpack('<QQq', section(elf, '.rela.dyn')):
        kind = info & 0xffffffff
        if kind == 8:
            require(slot not in relative and info >> 32 == 0, 'ambiguous relative slot')
            relative[slot] = add
        if kind == 6:
            require(slot not in imports and add == 0, 'ambiguous import')
            imports[slot] = dynamic[info >> 32]
    base = elf.secs['.plt']['address']
    for i, (slot, info, add) in enumerate(struct.iter_unpack('<QQq', section(elf, '.rela.plt'))):
        if info & 0xffffffff == 7:
            va = base + (i + 1) * 16
            entry = read(elf, '.plt', va, 16)
            require(entry[:2] == b'\xff\x25' and resolve(entry, va, 2) == slot and not add, 'PLT entry')
            plt[va] = dynamic[info >> 32]
    return relative, imports, plt


def function(obj, idx, pos, size, name, link):
    require(not pos and len(obj.section(idx)) == size, 'whole object function expected')
    body, mask = obj.body(idx, pos, size)
    fields = relocations(obj, idx)
    require(mask == tuple((r['offset'], r['width']) for r in fields), 'unexpected relaxation')
    address = link.symbols[name]
    linked = link.body(address, size)
    require(link.fdes[address]['end'] == address + size, 'linked extent')
    require(uc.same_code(body, mask, linked), 'changed outside the ELF fields')
    return dict(symbol=name, object=body.hex(), relocations=fields,
                linked_va=address, linked=linked.hex())


def collect(directory, details):
    objects = {}
    for item in sorted(directory.glob('*.rcgu.o')):
        obj = uc.Object(item.read_bytes())
        for names, idx, pos, size in obj.functions():
            for name in names:
                if name in objects:
                    old, a, b, c = objects[name]
                    require(old.body(a, b, c) == obj.body(idx, pos, size), 'inconsistent duplicate definition')
                objects[name] = obj, idx, pos, size
    root, = [s for s in objects if WIRE in s and 'EthereumTxEnvelope' in s]
    obj, idx, pos, size = objects[root]
    link = uc.Image((directory / 'probe').read_bytes())
    result = function(obj, idx, pos, size, root, link)
    if not details:
        return result
    address = result['linked_va']
    linked = bytes.fromhex(result['linked'])
    source_frame, frame = obj.frame(idx, pos), link.frame(address)
    require(uc.cause(source_frame, frame) == 'equal', 'link changed frame')
    table, = [i for i in obj.rela if obj.section_name(i) == '.rodata.' + root]
    require(obj.section(table) == bytes(20), 'expected one table with five RELAs')
    eh_index, = [i for i in obj.rela if obj.section_name(i) == '.eh_frame']
    lsda_index, = [i for i in range(len(obj.sh)) if obj.section_name(i) == '.gcc_except_table.' + root]
    result.update(table=relocations(obj, table), eh_frame=obj.section(eh_index).hex(),
                  eh_fields=relocations(obj, eh_index), lsda=obj.section(lsda_index).hex(),
                  cie=source_frame['cie'].hex(), personality=source_frame['personality'],
                  cfa=source_frame['cfa'].hex(), helpers={}, callbacks={}, vtables={})
    pointers, imports, plt = image_refs(link)
    for r in result['relocations']:
        symbol = r['object_symbol']
        dest = resolve(linked, address, r['offset'])
        require(r['addend'] == -4 and r['width'] == 4, 'root field shape')
        if symbol == '.rodata.' + root:
            for j in result['table']:
                value = read(link, '.rodata', dest + j['offset'], 4)
                require(struct.unpack('<i', value)[0] == address + j['addend'] - dest - j['offset'],
                        'bad linked jump table entry')
        elif symbol == 'memcpy':
            require(imports[dest] == symbol, 'linked memcpy import')
        elif symbol == '_Unwind_Resume':
            require(plt[dest] == symbol, 'linked unwind import')
        elif r['kind'] == 9:
            require(symbol in link.symbols and link.symbols[symbol] == pointers[dest], 'linked GOT symbol')
        elif symbol.startswith('anon.'):
            require(link.symbols[symbol] == dest, 'linked data symbol')
            if '.0.llvm.' in symbol:
                result['message'] = read(link, '.rodata', dest, 60).decode()
            else:
                loc = read(link, '.data.rel.ro', dest, 24)
                result['location'] = loc.hex()
                file_len, = struct.unpack_from('<Q', loc, 8)
                result['filename'] = read(link, '.rodata', pointers[dest], file_len).decode()
        else:
            require(symbol in objects and dest == link.symbols[symbol], 'linked helper symbol')
            helper = function(*objects[symbol], symbol, link)
            result['helpers'][symbol] = helper
            if 'OnceLock' not in symbol:
                continue
            key = resolve(bytes.fromhex(helper['linked']), dest, 48)
            entries = []
            for offset in [24, 32]:
                callback = link.slots[key + offset]
                require(link.symbols[callback] == pointers[key + offset], 'vtable callback')
                result['callbacks'][callback] = function(*objects[callback], callback, link)
                entries.append(callback)
            result['vtables'][symbol] = dict(va=key, entries=entries,
                                              raw=read(link, '.data.rel.ro', key, 40).hex())
    require(len(result['helpers']) == 21 and len(result['callbacks']) == 12, 'helper inventory')
    return result


if __name__ == '__main__':
    work = Path(sys.argv[1])
    output = {mode: collect(work / mode, mode == 'pair') for mode in ['baseline', 'input', 'pair']}
    print(json.dumps(output, indent=2, sort_keys=True))
