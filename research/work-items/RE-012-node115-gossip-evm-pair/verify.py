"""RE-012. Full #115 EvmKvsMsg pair reader and negative layout control."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[2] / 'tools'), str(HERE.parent / 'RE-002-node115-std-census'),
                str(HERE.parent / 'RE-012-node115-gossip-evm-pages')]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from census import object_functions
from comparison import read, rel32, resolve_import
from elf_index import sections

PAIR, U8, BYTES, ROWS = 0x2cd7660, 0x2cd7960, 0x232bd60, 0x232c140
RESIZE, ERROR, FREE, RESUME = 0x64df588, 0x64df498, 0x64df4a0, 0x63f0a50
FIELDS = {
    23: U8, 33: BYTES, 79: RESIZE, 101: ERROR, 172: FREE,
    185: U8, 198: BYTES, 244: RESIZE, 263: ERROR, 326: FREE,
    347: FREE, 410: FREE, 445: FREE, 453: RESUME,
}
SLOTS = {RESIZE: 0x635a7a0, ERROR: 0x141e264, FREE: 0x635de30}


def objects(folder):
    def one(lib):
        obj, = folder.glob('main.'+lib+'.*.o')
        return obj.read_bytes()
    return one('read'), one('bytes')


def extract(objs):
    result = {}
    for i, pc, part in [(0,PAIR,'4read4pair'), (0,U8,'$LT$u8$u20$as$u20$bincode_fork'),
                        (1,BYTES,'5bytes5bytes'), (0,ROWS,'4read4rows')]:
        result[pc], = [(name, body, fields) for names,body,fields in object_functions(objs[i])
                       for name in names if part in name]
    return result


def relocations(data, selected):
    name, body, fields = selected[PAIR]
    contents = {s['name']: data[s['offset']:s['offset']+s['size']] for s in sections(data)}
    require(contents['.text.'+name] == body, 'pair FUNC section')
    st = contents['.strtab']
    names = [st[i:st.index(0,i)].decode() for i,*_ in struct.iter_unpack('<IBBHQQ',contents['.symtab'])]
    refs = []
    for offset, info, addend in struct.iter_unpack('<QQq',contents['.rela.text.'+name]):
        kind = info & 0xffffffff
        symbol = names[info >> 32]
        dest = FIELDS[offset]
        if dest in (U8, BYTES):
            require(kind == (2 if dest == U8 else 4) and symbol == selected[dest][0], 'decoder binding')
        elif dest == RESUME:
            require(kind == 4 and symbol == '_Unwind_Resume', 'exception binding')
        else:
            require(kind == 9, 'expected GOTPCREL')
            if dest == ERROR:
                require('5alloc7raw_vec12handle_error' in symbol, 'allocation error')
            else:
                require(symbol == {RESIZE: '_rjem_realloc', FREE: '_rjem_sdallocx'}[dest], 'allocator')
        require(addend == -4 and body[offset:offset+4] == bytes(4), 'RELA field')
        refs.append(dict(offset=offset, kind=kind, width=4, addend=addend, symbol=symbol, target=hex(dest)))
    require([r['offset'] for r in refs] == list(FIELDS), 'RELA offsets')
    require([(r['offset'],r['kind'],r['addend']) for r in refs] == fields, 'FUNC fields')
    return refs


def inspect(im):
    fdes, ins, selected = {}, {}, set()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    for pc in [0x2ad7140, 0x26ff830, PAIR, BYTES, U8, ROWS, *SLOTS.values()]:
        _, end = im.exact_fde(pc)
        body = read(im, pc, end-pc)
        fdes[hex(pc)] = dict(end=hex(end), sha256=digest(body), offset=im.offset(pc))
        code = list(md.disasm(body,pc))
        require(sum(i.size for i in code) == len(body), f'disassembly {pc:#x}')
        ins.update({i.address: i for i in code})
        if pc in (PAIR, U8, BYTES, ROWS):
            selected.update(i.address for i in code)
    for slot,dst in SLOTS.items():
        require(im.relative()[slot] == dst, 'relative slot')
    stub = read(im, RESUME, 16)
    require(stub[:2] == b'\xff\x25' and rel32(stub,RESUME,2) == 0x64ee178, 'resume PLT')
    require(resolve_import(im,0x64ee178,'.rela.plt',7) == '_Unwind_Resume', 'jump slot')
    calls = {0x2ad93a3:0x605c55, 0x2ad9527:0x26ff830, 0x26ffa1b:PAIR, 0x26ffa2c:ROWS,
             0x26ffb08:PAIR, 0x26ffb19:ROWS, 0x26ffde3:PAIR, 0x26ffdf4:ROWS}
    require(read(im,0x605c55,9) == b'EvmKvsMsg', 'message')
    for pc,dst in calls.items():
        op = ins[pc]
        require((pc+op.size+op.disp if op.mnemonic == 'lea' else op.operands[-1].imm) == dst, 'edge')
        if dst == PAIR:
            require(op.op_str.startswith('rdx, '), 'element argument')
        selected.add(pc)
    require(ins[0x232c14e].op_str == 'r14, rdx' and ins[0x232c270].mnemonic == 'call'
            and ins[0x232c270].op_str == 'r14', 'reader invocation')
    text = im.named['.text']
    start = text['address']
    data = read(im,start,text['size'])
    for op, dst in [(b'\x48\x8d\x15',PAIR), (b'\xe8',ROWS)]:
        hits, n = [], -1
        while (n := data.find(op,n+1,len(data)-4)) >= 0:
            if rel32(data,start,n+len(op)) == dst:
                hits.append(start+n)
        require(hits == [k for k,v in calls.items() if v == dst], 'caller scan')
    _,end = im.exact_fde(PAIR)
    native = read(im, PAIR, end-PAIR)
    for offset,dst in FIELDS.items():
        prefix = b'\x48\x8d\x15' if dst == U8 else b'\xff\x15' if dst in SLOTS else b'\xe8'
        require(native[offset-len(prefix):offset] == prefix and PAIR+offset-len(prefix) in ins,
                'instruction operand')
        require(rel32(native,PAIR,offset) == dst, 'linked target')
    proof = dict(fdes=fdes, capstone=cs.__version__, edges={hex(k):hex(v) for k,v in calls.items()},
                 slots={hex(k):hex(v) for k,v in SLOTS.items()}, resume_plt=stub.hex(),
                 instructions={hex(pc):[ins[pc].bytes.hex(), ins[pc].mnemonic+' '+ins[pc].op_str]
                               for pc in sorted(selected)})
    return proof, native


def verify(im, root):
    proof, native = inspect(im)
    a,b,c = (objects(root / path) for path in ('first','second','implicit'))
    require(a == b, 'two identical object pairs')
    actual, negative = extract(a), extract(c)
    refs = relocations(a[0],actual)
    require(refs == relocations(c[0],negative), 'same bindings for implicit shrink')
    masks = [{k:r[k] for k in ('offset','kind','width','addend')} for r in refs]
    symbol, source, _ = actual[PAIR]
    control = negative[PAIR][1]
    require(len(source) == len(control) == len(native) == 457, 'pair extent')
    result = compare(source,native,masks)
    before = compare(control,native,masks)
    require(result['relocation_qualified'] and result['raw_equal_bytes'] == 405 and
            result['equal_non_relocation_bytes'] == result['non_relocation_bytes'] == 401, 'comparison')
    require(before['non_relocation_difference_offsets'] == [63,64,228,229]
            and not before['relocation_qualified'], 'implicit shrink')
    covered = {off+i:off for off in FIELDS for i in range(4)}
    for i in range(len(native)):
        bad = bytearray(native)
        bad[i] ^= 1
        require(compare(source,bad,masks)['relocation_qualified'] == (i in covered), 'mask control')
        if i in covered:
            off = covered[i]
            require(rel32(bad,PAIR,off) != FIELDS[off], 'changed target control')
    helpers = []
    for pc in (U8,BYTES,ROWS):
        name,code,fields = actual[pc]
        _,end = im.exact_fde(pc)
        raw = read(im,pc,end-pc)
        if pc == U8:
            require(code == raw and not fields, 'raw byte reader')
        else:
            require(len(code) != len(raw), 'unmatched helper extent')
        helpers.append(dict(start=pc,end=end,symbol=name,raw=raw.hex(),source=code.hex(),fields=fields,
                            comparison='already registered raw match' if pc == U8 else 'extent mismatch'))
    rec = dict(start=PAIR,end=PAIR+len(native),target_body_sha256=digest(native),raw=native.hex(),
               source_body_sha256=digest(source),source_symbol=symbol,source_offset=0,
               references=refs,relocations=masks,comparison=result,
               mutations=dict(non_operand=len(native)-len(covered),changed_binding=len(covered)))
    return dict(target_sha256=SHA256,records=[rec],helpers=helpers,implicit_shrink=before,
                implicit_source=control.hex(),**proof), source


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build',type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    doc, source = verify(load_image(),args.build)
    for name, expected in [('records.json',json.dumps(doc,indent=2, sort_keys=True)+'\n'), ('rebuilt.hex',source.hex()+'\n')]:
        if args.write:
            (HERE/name).write_text(expected)
        require((HERE/name).read_text()==expected,'evidence drift '+name)
    print(SHA256,len(doc['fdes']),'FDEs',len(doc['instructions']),'instructions')
    print(doc['records'][0]['comparison'],doc['records'][0]['mutations'])
    print('without explicit shrink',doc['implicit_shrink']['non_relocation_difference_offsets'])
    for row in doc['helpers']:
        print(hex(row['start']),len(row['source'])//2,row['end']-row['start'],row['comparison'])
