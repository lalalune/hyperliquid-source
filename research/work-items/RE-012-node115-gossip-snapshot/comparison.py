"""Validate full section/FUNC versus #115 FDE and every displacement."""
import struct

from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections

START = 0x4fbac40
END = 0x4fbad85
# Field, linked target (slot for GOTPCREL), expected source symbol fragment.
CALLS = {
    0x47: (0x64df480, '_rjem_malloc'), 0x66: (0x64df508, 'memcpy'),
    0x9c: (0x64df480, '_rjem_malloc'), 0xb3: (0x64df508, 'memcpy'),
    0xf7: (0x64df490, '18handle_alloc_error'), 0x107: (0x64df498, '12handle_error'),
    0x11e: (0x64e5be0, '9drop_slow'), 0x126: (0x64df4c0, '16panic_in_cleanup'),
    0x133: (0x4f35660, 'drop_in_place$LT$alloc..sync..ArcInner$LT$state..Greeting'),
    0x13b: (0x63f0a50, '_Unwind_Resume'), 0x141: (0x64df4c0, '16panic_in_cleanup'),
}
RESOLVED = {
    0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df498: 0x141e264,
    0x64e5be0: 0x5a8b8e0, 0x64df4c0: 0x1680cab,
}


def read(im, pc, length):
    start = im.offset(pc)
    return im.blob[start:start+length]


def rel32(data, pc, offset):
    return pc + offset + 4 + struct.unpack_from('<i', data, offset)[0]


def resolve_import(im, base, table, kind):
    section = im.named[table]
    for slot, info, addend in struct.iter_unpack('<QQq', read(im, section['address'], section['size'])):
        if slot == base:
            require(info & 0xffffffff == kind and addend == 0, 'import kind')
            symbol = im.named['.dynsym']['address'] + 24 * (info >> 32)
            index, = struct.unpack('<I', read(im, symbol, 4))
            return read(im, im.named['.dynstr']['address'] + index, 40).split(b'\0')[0].decode()
    raise ValueError('missing external import')


def extract(obj):
    secs = sections(obj)
    data = {s['name']: obj[s['offset']:s['offset']+s['size']] for s in secs}
    labels = []
    names = data['.strtab']
    for idx, _, _, section, _, _ in struct.iter_unpack('<IBBHQQ', data['.symtab']):
        label = names[idx:names.index(0, idx)].decode()
        labels.append(label or secs[section]['name'])
    (symbol, code, fields), = [(n, body, rs) for ns, body, rs in object_functions(obj)
                               for n in ns if '5state7compute17h' in n]
    section = '.text.' + symbol
    require(data[section] == code and len(code) == END-START, 'full source FUNC')
    refs = []
    for off, info, addend in struct.iter_unpack('<QQq', data['.rela' + section]):
        target, expected = CALLS[off]
        name = labels[info >> 32]
        kind = 4 if off in (0x133, 0x13b) else 9
        require(info & 0xffffffff == kind and addend == -4, 'RELA type and addend')
        require(expected in name and code[off:off+4] == bytes(4), 'source call binding')
        refs.append(dict(offset=off, kind=kind, addend=addend, width=4, symbol=name, target=hex(target)))
    require([r['offset'] for r in refs] == list(CALLS), 'missing displacement')
    require([(r['offset'], r['kind'], r['addend']) for r in refs] == fields, 'FUNC relocations')
    return symbol, code, refs


def comparison(im, objects):
    require(objects[0].resolve() != objects[1].resolve(), 'separate builds')
    first, second = (extract(p.read_bytes()) for p in objects)
    require(first == second, 'source build drift')
    symbol, code, refs = first
    require(im.exact_fde(START) == (START, END), 'native FDE')
    body = read(im, START, END-START)
    relative = im.relative()
    for r in refs:
        off = r['offset']
        addr = rel32(body, START, off)
        require(addr == CALLS[off][0], f'call field {off:#x}')
        if r['kind'] == 9:
            require(body[off-2:off] == b'\xff\x15', 'indirect call')
            if addr in RESOLVED:
                require(relative[addr] == RESOLVED[addr], 'relative slot')
                r['destination'] = hex(relative[addr])
            else:
                require(resolve_import(im, addr, '.rela.dyn', 6) == 'memcpy', 'copy import')
                r['destination'] = 'memcpy'
        else:
            require(body[off-1] == 0xe8, 'direct call')
            if off == 0x13b:
                plt = read(im, addr, 6)
                require(plt[:2] == b'\xff\x25', 'unwind PLT')
                slot = rel32(plt, addr, 2)
                require(resolve_import(im, slot, '.rela.plt', 7) == '_Unwind_Resume', 'unwind import')
                r['destination'] = '_Unwind_Resume'
            else:
                require(im.exact_fde(addr)[0] == addr, 'cleanup target')
                r['destination'] = hex(addr)
    masks = [{key: r[key] for key in ('offset', 'kind', 'width', 'addend')} for r in refs]
    result = compare(code, body, masks)
    require(result['relocation_qualified'] and result['raw_equal_bytes'] == 281, 'native comparison')
    covered = {off+i: off for off in CALLS for i in range(4)}
    for index in range(len(code)):
        mutated = bytearray(body)
        mutated[index] ^= 1
        require(compare(code, mutated, masks)['relocation_qualified'] == (index in covered), 'mask expansion')
        if index in covered:
            field = covered[index]
            require(rel32(mutated, START, field) != CALLS[field][0], 'changed displacement')
    rec = dict(start=START, end=END, source_offset=0, source_symbol=symbol,
               target_body_sha256=digest(body), source_body_sha256=digest(code), raw=body.hex(),
               comparison=result, relocations=masks, references=refs,
               mutations=dict(non_operand=len(body)-len(covered), changed_binding=len(covered)))
    return rec, code
