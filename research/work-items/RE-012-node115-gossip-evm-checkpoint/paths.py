"""Full runtime directory path and the two Display callbacks used by it."""
import struct
from pathlib import Path
from byte_progress import compare, digest, require
from census import object_functions
from comparison import read, rel32, resolve_import
from elf_index import sections

PATH, OWNED, STRING, BORROW = 0x25d3e50, 0x25eb3b0, 0x2506030, 0x1696d50
EDGES = {
    PATH: {35: OWNED, 47: 0x434739, 54: 0x64df6e8, 82: STRING, 104: 0x64e0a98,
           116: 0x43aa84, 150: 0x64df4a0, 189: 0x64df4a0, 197: 0x63f0a50},
    OWNED: {22: BORROW, 41: 0x43b857, 52: 0x64df6f0},
    STRING: {16: 0x64df720},
    BORROW: {19: 0x64df720},
}
SYMBOLS = {
    0x64df6e8: 'fmt6format12format_inner', 0x64e0a98: 'fmt3num3impy',
    0x64df4a0: '_rjem_sdallocx', 0x63f0a50: '_Unwind_Resume',
    0x64df6f0: 'core3fmt5write', 0x64df720: 'Formatter3pad',
}
TEMPLATES = {0x434739:b'\xc0\x0b/checkpoint\0', 0x43aa84:b'\xc0\x01/\xc0\0', 0x43b857:b'\xc0\0'}


def objects(folder):
    obj, = sorted(folder.glob('replay.node_runtime-*.o'))
    return obj.read_bytes()


def rebuild(im, folders, code):
    obj, other = map(objects,folders)
    require(obj == other, 'runtime object repeat')
    secs = sections(obj)
    data = {s['name']:obj[s['offset']:s['offset']+s['size']] for s in secs}
    names = data['.strtab']
    syms = []
    for i,_,_,idx,off,size in struct.iter_unpack('<IBBHQQ',data['.symtab']):
        name = names[i:names.index(0,i)].decode()
        if idx and idx < len(secs):
            section = secs[idx]['name']
            syms.append((name or section, data[section][off:off+size]))
        else:
            syms.append((name,b''))
    funcs = {name:(body,fields) for labels,body,fields in object_functions(obj) for name in labels}
    directory, = [s for s in funcs if '17EvmCheckpointHome9directory' in s]
    bound = {PATH: directory}
    require(resolve_import(im,0x64ee178,'.rela.plt',7) == '_Unwind_Resume' and
            rel32(read(im,0x63f0a50,6),0x63f0a50,2)==0x64ee178, 'unwind import')
    records, out = [], bytearray()
    initial = bytes.fromhex(Path(__file__).with_name('initial.hex').read_text())
    for pc,targets in EDGES.items():
        symbol = bound[pc]
        source, fields = funcs[symbol]
        section = '.text.'+symbol
        start, end = im.exact_fde(pc)
        raw = read(im,pc,end-pc)
        require(start==pc and len(source)==len(raw) and source==data[section], f'extent {pc:#x}')
        refs = []
        for offset, info, addend in struct.iter_unpack('<QQq', data['.rela'+section]):
            name, literal = syms[info >> 32]
            dst, kind = targets[offset], info & 0xffffffff
            require(addend == -4 and source[offset:offset+4]==bytes(4), 'RELA operand')
            require(rel32(raw,pc,offset)==dst, 'target displacement')
            if dst in EDGES:
                require(kind == 2 and name.startswith('.text.'), 'callback')
                bound[dst] = name.removeprefix('.text.')
                require(('6String' if dst == STRING else '$RF$T') in name, name)
            elif dst in TEMPLATES:
                require(kind == 2 and literal == TEMPLATES[dst] == read(im,dst,len(literal)), 'template')
            else:
                require(kind == (4 if dst==0x63f0a50 else 9) and SYMBOLS[dst] in name, name)
            op, = [i for a,i in code.items() if pc<=a<end and a+i.size==pc+offset+4]
            require((op.imm_size if kind==4 else op.disp_size)==4, 'field width')
            refs.append(dict(offset=offset,kind=kind,addend=addend,width=4,target=hex(dst),symbol=name))
        require([r['offset'] for r in refs]==list(targets) and
                fields==[(r['offset'],r['kind'],r['addend']) for r in refs], 'all RELA fields')
        masks = [{k:r[k] for k in ('offset','kind','width','addend')} for r in refs]
        result = compare(source,raw,masks)
        require(result['relocation_qualified'], 'non-relocation difference')
        covered = {base+i:base for base in targets for i in range(4)}
        for n in range(len(raw)):
            bad = bytearray(raw)
            bad[n] ^= 1
            require(compare(source,bad,masks)['relocation_qualified']==(n in covered), 'mask')
            if n in covered:
                at = covered[n]
                require(rel32(bad,pc,at)!=targets[at], 'binding mutation')
        rec = dict(start=pc,end=end,raw=raw.hex(),source_symbol=symbol,source_offset=len(out),
                   target_body_sha256=digest(raw),source_body_sha256=digest(source),comparison=result,
                   relocations=masks,references=refs,mutations=len(raw))
        if pc == PATH:
            control = compare(initial,raw,masks)
            require(control['non_relocation_difference_offsets']==[14,19,21,26,31,43,67,78,90,95,100,112,124],
                    'named local layout')
            rec['initial_comparison'] = control
        if pc == BORROW:
            rec['already_registered']='node115-sysroot-storage-shard-1696d50'
        records.append(rec)
        out.extend(source)
    return dict(records=records,runtime_object_sha256=digest(obj)),out
