"""Compare full Rust functions to the selected #115 ELF FDEs."""
import struct

from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections

PAIR, SIZE, MESSAGE = 0x2cd7fb0, 0x232d8b0, 0x2787e80
LENGTH, COUNT, GROW, WRAPPER = 0x2935e30, 0x29360e0, 0x231e050, 0x232baa0
COPY, PANIC = 0x64df508, 0x64df520
NAMES = {
    PAIR: '5batch4pair', SIZE: '5batch4size', MESSAGE: '5batch7message',
    LENGTH: '5batch6length6length', COUNT: '5batch6length6length',
    GROW: 'reserve21do_reserve_and_handle', WRAPPER: '5batch6encode',
}
LENS = {PAIR:318, SIZE:299, MESSAGE:334, LENGTH:680, COUNT:155, GROW:127, WRAPPER:362}
FIELDS = {
    PAIR: {45:LENGTH, 104:COPY, 140:LENGTH, 191:COPY, 270:GROW, 305:GROW},
    SIZE: {45:COUNT, 113:COUNT, 157:COUNT, 289:0x643b688, 295:PANIC},
    MESSAGE: {120:LENGTH, 170:PAIR, 279:GROW, 318:GROW},
    LENGTH: {p:GROW for p in [310,366,422,482,538,598,654]},
    COUNT: {145:0x6440bd8, 151:PANIC},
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


def location(data, symbols, name):
    at, info, addend = struct.unpack('<QQq', data['.rela' + name])
    require(at == 0 and info & 0xffffffff == 1, 'location filename')
    _, length, line, col = struct.unpack('<QQII', data[name])
    filename = data[symbols[info >> 32]][addend:addend+length].decode()
    require(filename.endswith('gossip-evm-pages/length.rs') and line == 19 and col == 9,
            f'checked add source {filename} {line} {col}')
    return filename, line, col


def extract(obj):
    secs = sections(obj)
    data = {s['name']: obj[s['offset']:s['offset']+s['size']] for s in secs}
    names = data['.strtab']
    symbols = []
    for i, _, _, idx, _, _ in struct.iter_unpack('<IBBHQQ',data['.symtab']):
        symbols.append(names[i:names.index(0,i)].decode() or secs[idx]['name'])
    functions = list(object_functions(obj))
    selected = {}
    for pc, fragment in NAMES.items():
        (function,) = [(name,body,fields) for labels,body,fields in functions
                       for name in labels if fragment in name and len(body)==LENS[pc]]
        selected[pc] = function
    result = {}
    for pc, (name, body, fields) in selected.items():
        section = ('.text.unlikely.' if pc == GROW else '.text.') + name
        require(data[section] == body, f'full source section {name}')
        if pc not in FIELDS:
            result[pc] = (name, body, fields)
            continue
        refs = []
        for offset, info, addend in struct.iter_unpack('<QQq', data['.rela'+section]):
            target = FIELDS[pc][offset]
            symbol = symbols[info >> 32]
            kind = info & 0xffffffff
            ref = dict(offset=offset, kind=kind, addend=addend, width=4,
                       symbol=symbol, target=hex(target))
            require(body[offset:offset+4]==bytes(4) and addend==-4, 'RELA placeholder')
            if target in selected:
                require(kind==4 and symbol==selected[target][0], 'local helper binding')
            elif target == COPY:
                require(kind==9 and symbol=='memcpy', 'copy reference')
            elif target == PANIC:
                require(kind==9 and symbol.endswith('panic_const_add_overflow'), 'checked add')
            else:
                require(kind==2 and symbol.startswith('.data.rel.ro.'), 'panic location')
                ref['source_location'] = location(data,symbols,symbol)
            refs.append(ref)
        require([(r['offset'],r['kind'],r['addend']) for r in refs]==fields, 'FUNC relocations')
        require([r['offset'] for r in refs]==list(FIELDS[pc]), 'all operands')
        result[pc] = (name,body,refs)
    return result


def comparison(im, objects):
    first,second = (p.read_bytes() for p in objects)
    require(objects[0].resolve()!=objects[1].resolve() and first==second, 'two identical build objects')
    require(resolve_import(im,COPY,'.rela.dyn',6)=='memcpy', 'native memcpy')
    require(im.relative()[PANIC]==0x1681da0, 'overflow slot')
    rebuilt = bytearray()
    records, misses = [], []
    for pc,(name,code,refs) in extract(first).items():
        _,end=im.exact_fde(pc)
        target=read(im,pc,end-pc)
        rec=dict(start=pc,end=end,source_symbol=name,source_body_sha256=digest(code),
                 target_body_sha256=digest(target),raw=target.hex())
        if pc not in FIELDS:
            require(len(code)!=len(target),'unexpected extent')
            misses.append(dict(**rec, source=code.hex(), source_fields=refs, comparison='extent mismatch'))
            continue
        require(len(code)==len(target),'extent')
        for ref in refs:
            off,kind=ref['offset'],ref['kind']
            dst=rel32(target,pc,off)
            require(dst==FIELDS[pc][off], 'linked displacement')
            if kind==4:
                require(target[off-1]==0xe8 and im.exact_fde(dst)[0]==dst, 'linked direct call')
            elif kind==9:
                require(target[off-2:off]==b'\xff\x15', 'linked indirect call')
                ref['destination']='memcpy' if dst==COPY else hex(im.relative()[dst])
            else:
                require(target[off-3:off]==b'\x48\x8d\x3d', 'linked location address')
                loc=im.location(dst,im.relative())
                require(tuple(loc)==('z_forks/bincode-fork/src/enc/write.rs',78,9), 'add location')
                ref['target_location']=loc
        masks=[{k:r[k] for k in ('offset','kind','width','addend')} for r in refs]
        result=compare(code,target,masks)
        require(result['relocation_qualified'],f'non-operand change at {pc:#x}')
        covered={off+i:off for off in FIELDS[pc] for i in range(4)}
        for index in range(len(target)):
            bad=bytearray(target)
            bad[index]^=1
            require(compare(code,bad,masks)['relocation_qualified']==(index in covered),'mask control')
            if index in covered:
                off=covered[index]
                require(rel32(bad,pc,off)!=FIELDS[pc][off],'changed binding')
        rec.update(source_offset=len(rebuilt),relocations=masks,references=refs,comparison=result,
                   mutations=dict(non_operand=len(target)-len(covered), changed_binding=len(covered)))
        rebuilt.extend(code)
        records.append(rec)
    return records,misses,rebuilt
