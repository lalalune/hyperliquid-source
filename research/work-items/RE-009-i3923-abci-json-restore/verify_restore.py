"""Full ELF comparison of the #115 JSON state boundary. Read only the capture."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,'research/work-items/RE-009-i3923-abci-priority-tracker-field')
from verify_pt import Target, SHA, functions, frame, sha, operands, require, compare, inspect

ENTRY, ROOT = 0x3ef18b0, 0x404c260
TOKENS = {ENTRY:'10from_trait',ROOT:'18deserialize_struct'}
ROLES = {
    ROOT:'deserialize_struct',0x40908e0:'deserialize_struct',
    0x635de30:'_rjem_sdallocx',0x6355830:'_rjem_malloc',
    0x3ef1a90:'peek_error',0x3f22170:'..StateExchange',0x3cf1010:'..StateExchange',
    0x3f3be70:'..AbciStateDe',0x1680cab:'panic_in_cleanup',0x63f0a50:'_Unwind_Resume',
    0x3f479f0:'next_key_seed',0x5c56b60:'parse_str',0x3ef1b00:'ignore_value',
    0x64df508:'memcpy',0x3f4cb30:'next_element_seed',0x3ef3560:'end_seq',
    0x3ef34a0:'end_map',0x45a8f80:'invalid_length',0x3f38b20:'repr_bitpacked',
    0x4671240:'fix_position',0x46f32c0:'6custom',0x3ef2ab0:'peek_invalid_type',
    0x141e251:'handle_alloc_error',0x1681da0:'panic_const_add_overflow',
    0x1681e40:'panic_const_sub_overflow',0x3f1c010:'result..Result',0x3f29440:'boxed..Box',
    0x46dd7f0:'Display',
}


def frames(t, paths, name, va):
    row = t.fdes[va]
    _, (cie, fde) = inspect(paths,name,set())
    a,b = bytearray(cie),bytearray(fde)
    path, = [p for p in paths if ('.gcc_except_table.'+name).encode() in p.read_bytes()]
    with path.open('rb') as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name('.symtab')
        sym, = [s for s in syms.iter_symbols() if s.name==name and s['st_size']]
        rels = list(elf.get_section_by_name('.rela.eh_frame').iter_relocations())
        def ref(r):
            return syms.get_symbol(r['r_info_sym'])
        pc, = [r for r in rels if ref(r)['st_shndx']==sym['st_shndx']]
        data = elf.get_section_by_name('.eh_frame').data()
        o = pc['r_offset']-8
        c = o+4-struct.unpack_from('<I',data,o+4)[0]
        per, = [r for r in rels if r['r_offset']==c+19]
        exc, = [r for r in rels if r['r_offset']==o+17]
        require(all(r['r_info_type']==2 and r['r_addend']==0 for r in (per,exc,pc)),'PC32')
        require(ref(per).name=='DW.ref.rust_eh_personality','personality')
        sec = elf.get_section(ref(exc)['st_shndx'])
        require(sec.name=='.gcc_except_table.'+name,'LSDA')
        require(elf.get_section_by_name('.rela'+sec.name) is None,'LSDA relocations')
        table = sec.data()
        require(table[:2]==b'\xff\x9b' and table==t.read(row['lsda'],len(table)),'LSDA content')
    got = 0x64efa28
    require(t.relative[got]==0x5cad7b0,'personality slot')
    struct.pack_into('<i',a,19,got-row['cie']-19)
    struct.pack_into('<Ii',b,4,row['fde']+4-row['cie'],va-row['fde']-8)
    struct.pack_into('<i',b,17,row['lsda']-row['fde']-17)
    require(a==frame(t.read,row['cie']) and b==frame(t.read,row['fde']),'placed CFI')
    return dict(placed_cie=a.hex(),placed_fde=b.hex(),lsda=table.hex())


def constants(t,paths,need):
    out = {}
    for p in paths:
        raw = p.read_bytes()
        if not any(k.encode() in raw for k in need):
            continue
        with p.open('rb') as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                i = sym['st_shndx']
                if not isinstance(i,int):
                    continue
                label = sym.name or elf.get_section(i).name
                if label not in need:
                    continue
                dest = need[label]
                sec = elf.get_section(i)
                pos = sym['st_value']
                size = sym['st_size'] or sec.data_size
                body = sec.data()[pos:pos+size]
                rel = elf.get_section_by_name('.rela'+sec.name)
                item = dict(address=dest)
                if rel is None:
                    require(body==t.read(dest,len(body)),'constant '+hex(dest))
                    item['literal'] = body.hex()
                else:
                    r, = list(rel.iter_relocations())
                    ref = syms.get_symbol(r['r_info_sym'])
                    key = r['r_offset']
                    require(pos==0 and r['r_info_type']==1,'absolute pointer')
                    ptr = t.relative[dest+key]
                    item['pointer'] = ptr
                    if key==24:
                        require(len(body)==32 and body==t.read(dest,32) and 'Expected' in ref.name
                                and ptr in [0x3c4d7b0,0x5c4f180] and ptr in t.fdes,'vtable')
                        item['vtable'] = body.hex()
                        if ptr==0x3c4d7b0:
                            method, = functions(paths,ref.name)
                            (slot,literal), = method[2]
                            require(compare(method[1],t.body(ptr),[slot])['relocation_qualified'],'visitor fmt')
                            # Resolve the method's single string operand in its own object.
                            values,_ = inspect(paths,ref.name,{literal})
                            at, = [dest for _,dest in operands(t.disassemble(ptr,t.body(ptr)),ptr,
                                                              ptr+len(method[1])).values()]
                            require(values[literal]==t.read(at,18)==b'struct AbciStateDe','visitor text')
                            item.update(text=at,method=method[1].hex())
                    else:
                        require(key==0 and len(body) in [16,24],'string record')
                        at = ref['st_value']+r['r_addend']
                        text = elf.get_section(ref['st_shndx']).data()
                        length = int.from_bytes(body[8:16],'little')
                        source = text[at:at+length]
                        native = t.read(ptr,int.from_bytes(t.read(dest+8,8),'little'))
                        if len(body)==16:
                            require(native==source==b'struct AbciStateDe with 1 element','expected type')
                            item['expected'] = source.decode()
                        else:
                            suffix = b'/src/'+native.split(b'/')[-1]
                            require(source.endswith(suffix) and suffix in [b'/src/read.rs',b'/src/de.rs'],'file')
                            item.update(file=suffix.decode(),source=struct.unpack('<II',body[16:]),
                                        native=struct.unpack('<II',t.read(dest+16,8)))
                require(out.setdefault(dest,item)==item,'ambiguous data')
    require(set(out)==set(need.values()),'missing data')
    return [out[x] for x in sorted(out)]


def select(paths,va):
    # Identify the specialization by its allocation size and state cleanup references.
    if va==ROOT:
        _,_,refs = select(paths,ENTRY)
        name, = [s for _,s in refs if TOKENS[ROOT] in s]
        fn, = functions(paths,name)
        return fn
    fn, = [f for f in functions(paths,TOKENS[va]) if struct.pack('<I',10152) in f[1]
           and any('StateExchange' in s for _,s in f[2])]
    return fn


def inspect_build(t,folder):
    paths = sorted((folder/'base').glob('*.rcgu.o'))
    alt = sorted((folder/'plain').glob('*.rcgu.o'))
    result = []
    data, helpers = {}, {}
    pair = {va:select(paths,va) for va in TOKENS}
    for va,(sym,code,refs) in pair.items():
        native = t.body(va)
        slots = [row for row,_ in refs]
        cmp = compare(code,native,slots)
        require(cmp['relocation_qualified'],'fixed bytes')
        ops = operands(t.disassemble(va,native),va,va+len(native))
        require(list(ops)==[row['offset'] for row in slots],'all operands')
        bindings = []
        for row,name in refs:
            off = row['offset']
            kind = row['kind']
            ins,addr = ops[off]
            require(kind in (2,4,9) and row['width']==4 and row['addend']==-4
                    and code[off:off+4]==bytes(4),'RELA')
            dest = t.relative.get(addr,addr) if kind==9 else addr
            if kind==2 and t.section(addr)['name']!='.text':
                require(data.setdefault(name,addr)==addr and ins.mnemonic=='lea','data binding')
                role = t.section(addr)['name']
            else:
                role = ROLES[dest]
                require(role in name,'helper role '+name)
                if dest==ROOT:
                    require(name==pair[ROOT][0],'wrapper to local reader')
                if dest not in (0x64df508,0x63f0a50):
                    require(dest in t.fdes,'helper FDE')
                    helpers.setdefault(name.removeprefix('.text.'),dest)
            bindings.append(dict(offset=off,site=ins.address,address=addr,target=dest,role=role))
        _,neg,negrefs = select(alt,va)
        require(len(neg)!=len(native),'plain vector control')
        result.append(dict(start=va,end=va+len(code),target=native.hex(),comparison=cmp,
                           relocations=slots,bindings=bindings,unwind=frames(t,paths,sym,va),
                           frame=t.fdes[va],control=dict(size=len(neg),sha256=sha(neg),slots=len(negrefs)),
                           code=code))
    return result,constants(t,paths,data),helper_checks(t,paths,helpers)


def helper_checks(t,paths,wanted):
    result = {}
    for p in paths:
        with p.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or sym.name not in wanted:
                    continue
                dest = wanted[sym.name]
                if dest==ROOT:
                    continue
                section = elf.get_section(sym['st_shndx'])
                src = section.data()
                require(len(src)==sym['st_size'] and not sym['st_value'],'helper extent')
                native = t.body(dest)
                rel = elf.get_section_by_name('.rela'+section.name)
                slots = [dict(offset=r['r_offset'],kind=r['r_info_type'],width=4,addend=r['r_addend'])
                         for r in rel.iter_relocations()] if rel else []
                status = None
                if len(src)==len(native):
                    require(all(s['kind'] in [2,4,9] for s in slots),'helper mask')
                    status = compare(src,native,slots)
                row = dict(va=dest,size=len(src),native=len(native),source_sha256=sha(src),
                           target_sha256=sha(native),comparison=status,slots=slots if status else None)
                require(result.setdefault(dest,row)==row,'duplicate helper')
    return [result[k] for k in sorted(result)]


def imports(t):
    target = Path('artifacts/node/115/hl-node')
    with target.open('rb') as f:
        elf = ELFFile(f)
        for name,slot,kind,expected in [('.rela.dyn',0x64df508,6,'memcpy'),
                                        ('.rela.plt',0x64ee178,7,'_Unwind_Resume')]:
            rel = elf.get_section_by_name(name)
            syms = elf.get_section(rel['sh_link'])
            r, = [r for r in rel.iter_relocations() if r['r_offset']==slot]
            require(r['r_info_type']==kind and syms.get_symbol(r['r_info_sym']).name==expected,'import')
        jmp, = t.disassemble(0x63f0a50,t.read(0x63f0a50,6))
        require(jmp.mnemonic=='jmp' and operands([jmp],0x63f0a50,0x63f0a56)[2][1]==0x64ee178,'PLT')


def main(a,b):
    t = Target()
    require(a.resolve()!=b.resolve(),'separate builds')
    imports(t)
    print('Node #115 RE-009 #3923',SHA)
    caller = t.body(0x422e410)
    edges = operands(t.disassemble(0x422e410,caller),0x422e410,0x422e410+len(caller))
    call, = [i for i,d in edges.values() if i.address==0x422e62e and d==ENTRY]
    require(call.mnemonic=='call','JSON restore caller')
    first = inspect_build(t,a)
    require(first==inspect_build(t,b),'two builds')
    records,data,helpers = first
    output = b''
    for row in records:
        va = row['start']
        code = row.pop('code')
        slots = row['relocations']
        native = t.body(va)
        mask = {r['offset']+i for r in slots for i in range(4)}
        row.update(source_offset=len(output),source_body_sha256=sha(code),target_body_sha256=sha(native))
        output += code
        same = [x for x,r in t.fdes.items() if r['end']-x==len(code)]
        hits = sorted(x for x in same if compare(code,t.body(x),slots)['relocation_qualified'])
        row.update(same_extent=len(same),hits=hits)
        require(va in hits,'FDE census')
        print(hex(va),hex(va+len(code)),'raw',row['comparison']['raw_equal_bytes'],
              'fixed',len(code)-len(mask),'slots',len(slots),'of',len(same),'hits',list(map(hex,hits)))
        print('source',sha(code),'native',sha(native),'plain',row['control']['size'])
        print('CIE FDE LSDA',*(len(v)//2 for v in row['unwind'].values()))
        for i in range(len(code)):
            bad = bytearray(native)
            bad[i] ^= 1
            require(compare(code,bad,slots)['relocation_qualified']==(i in mask),'fixed flip')
        for link in row['bindings']:
            bad = bytearray(native)
            off = link['offset']
            bad[off] ^= 1
            changed = operands(t.disassemble(va,bytes(bad)),va,va+len(code))
            require(changed[off][1]!=link['address'],'operand flip')
        for bad in [native[1:],native+b'\0']:
            try:
                compare(code,bad,slots)
            except ValueError as e:
                require('extent' in str(e),'boundary exception')
            else:
                raise ValueError('extent accepted')
        print('rejected fixed flips, operand flips, short and long')
    for d in data:
        print(hex(d['address']),{k:v for k,v in d.items() if k!='address'})
    for h in helpers:
        print('helper',hex(h['va']),h['size'],h['native'],h['comparison'] and h['comparison']['relocation_qualified'])
    doc = dict(node115=SHA,caller=dict(site=call.address,code=call.bytes.hex(),target=ENTRY),
               records=records,constants=data,helpers=helpers)
    for name,blob in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',output)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
