"""Check the display-name sequence and tuple element against the pinned ELF and two independent compiler outputs."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-009-i3923-abci-priority-tracker-field')
sys.path.insert(0,str(BASE))
from verify_pt import Target, SHA, functions, frame, sha, operands, require, compare

SEQ, ELEM = 0x4186d30, 0x41ac410
ROLES = {
    ELEM:'SerializeSeq$GT$17serialize_element', 0x37c3960:'next_tree', 0x3d50270:'write_array_len',
    0x6355830:'_rjem_malloc', 0x635de30:'_rjem_sdallocx',
    0x41cf6c0:'SerializeTuple$GT$17serialize_element',
    0x41ce910:'SerializeTuple$GT$17serialize_element',
    0x41d35d0:'SerializeTuple$GT$17serialize_element',
    0x41d31e0:'SerializeTuple$GT$17serialize_element',
    0x41d3f60:'SerializeTuple$GT$3end', 0x41d4150:'SerializeTuple$GT$3end',
    0x43bd910:'do_reserve_and_handle', 0x41acea0:'SerializeSeq$GT$3end',
    0x6481ff8:'.data.rel.ro.', 0x1681da0:'panic_const_add_overflow',
    0x141e264:'raw_vec12handle_error', 0x63f0a50:'_Unwind_Resume',
}


def find(paths):
    # The first collect_seq in the derived named writer is the map.
    keys = [s for n,b,refs in functions(paths,'DisplayNames') if 'serialize17h' in n
            for r,s in refs if '11collect_seq' in s]
    require(len(keys)==2,'map then retention vector')
    item, = [x for x in functions(paths,'11collect_seq') if x[0]==keys[0]]
    require(any('next_tree' in s for r,s in item[2]),'map')
    return item


def metadata(t,paths,name,loc,VA):
    path, = [p for p in paths if ('.gcc_except_table.'+name).encode() in p.read_bytes()]
    with path.open('rb') as f:
        e = ELFFile(f)
        syms = e.get_section_by_name('.symtab')
        def section(r):
            return syms.get_symbol(r['r_info_sym'])['st_shndx']

        sym, = [s for s in syms.iter_symbols() if s.name==name and s['st_size']]
        require(e['e_type']=='ET_REL' and sym['st_info']['type']=='STT_FUNC','compiler function')
        rels = list(e.get_section_by_name('.rela.eh_frame').iter_relocations())
        pc, = [r for r in rels if section(r)==sym['st_shndx']]
        data = e.get_section_by_name('.eh_frame').data()
        o = pc['r_offset']-8
        c = o+4-struct.unpack_from('<I',data,o+4)[0]
        per, = [r for r in rels if r['r_offset']==c+19]
        exc, = [r for r in rels if r['r_offset']==o+17]
        require(all(r['r_info_type']==2 and r['r_addend']==0 for r in (per,exc,pc)),'unwind PC32')
        require(syms.get_symbol(per['r_info_sym']).name=='DW.ref.rust_eh_personality','personality')
        lsda = e.get_section(section(exc))
        require(lsda.name=='.gcc_except_table.'+name,'exception table')
        row = t.fdes[VA]
        got = 0x64efa28
        require(t.relative[got]==0x5cad7b0 and len(t.body(t.relative[got]))>0,'personality target')
        cie, fde = (frame(lambda p,n:data[p:p+n],p) for p in (c,o))
        a,b = bytearray(cie),bytearray(fde)
        struct.pack_into('<i',a,19,got-row['cie']-19)
        struct.pack_into('<Ii',b,4,row['fde']+4-row['cie'],VA-row['fde']-8)
        struct.pack_into('<i',b,17,row['lsda']-row['fde']-17)
        require(a==frame(t.read,row['cie']) and b==frame(t.read,row['fde']),'placed frames')
        table = lsda.data()
        require(table[:3]==bytes.fromhex('ffff01') and table[3]<128,'LSDA encoding')
        n = 4+table[3]
        require(n==(21 if VA==SEQ else 33) and table[:n]==t.read(row['lsda'],n) and not any(table[n:]),'LSDA')
        if VA == SEQ:
            require(loc is None,'no sequence data')
            return dict(placed_cie=a.hex(),placed_fde=b.hex(),lsda=table[:n].hex(),personality_slot=got)
        obj = e.get_section_by_name(loc).data()
        ptr, = list(e.get_section_by_name('.rela'+loc).iter_relocations())
        require(ptr['r_offset']==0 and ptr['r_addend']==0 and ptr['r_info_type']==1,'location pointer')
        pathdata = e.get_section(section(ptr)).data()
        start = syms.get_symbol(ptr['r_info_sym'])['st_value']
        pathdata = pathdata[start:].split(bytes(1),1)[0]
        require(obj==struct.pack('<QQII',0,len(pathdata),528,17) and pathdata.endswith(b'rmps/src/encode.rs'),
                'local overflow site')
        require(t.read(0x6481ff8,24)==struct.pack('<QQII',0,61,525,17) and
                t.read(t.relative[0x6481ff8],61).endswith(b'rmp-serde/src/encode.rs'),'native overflow site')
        return dict(placed_cie=a.hex(),placed_fde=b.hex(),lsda=table[:n].hex(),
                    object_location=[528,17],native_location=[525,17],personality_slot=got)


def extract(t,root,VA):
    paths = sorted((root/'base').glob('app-*.rcgu.o'))
    name,code,refs = find(paths)
    if VA == ELEM:
        callee, = [s.removeprefix('.text.') for _,s in refs if ROLES[ELEM] in s]
        (name,code,refs), = [i for i in functions(paths,ROLES[ELEM]) if i[0]==callee]
    N = len(t.body(VA))
    locs = [s for r,s in refs if r['kind']==2 and s.startswith('.data.rel.ro.')]
    loc, = locs if VA == ELEM else [None]
    info = metadata(t,paths,name,loc,VA)
    syms = {}
    for token in (ROLES[ELEM],'next_tree','btree..map..Iter','SerializeTuple$GT$17serialize_element',
                  'SerializeTuple$GT$3end','write_array_len','do_reserve_and_handle',
                  'SerializeSeq$GT$3end'):
        for s,b,f in functions(paths,token):
            syms[s]=(b,[r for r,_ in f])
    direct = {}
    native = t.body(VA)
    external = operands(t.disassemble(VA,native),VA,VA+N)
    slots = [r for r,_ in refs]
    require(len(slots)==(9 if VA==SEQ else 14) and list(external)==[r['offset'] for r in slots],'relocation coverage')
    bindings = []
    names = {}
    for r,s in refs:
        off = r['offset']
        ins,x = external[off]
        dest = t.relative[x] if r['kind']==9 else x
        require(r['addend']==-4 and r['width']==4 and code[off:off+4]==bytes(4),'RELA')
        require(ins.mnemonic==('lea' if dest==0x6481ff8 else 'jmp' if ins.address==0x41ac52e else 'call'),'slot instruction')
        require(ROLES[dest] in s and names.setdefault(s,dest)==dest and
                r['kind']==(2 if ins.mnemonic=='lea' else 9 if dest!=x else 4),'role')
        bindings.append(dict(offset=off,site=ins.address,role=ROLES[dest],address=x,target=dest))
        if r['kind']==4 and s!='_Unwind_Resume':
            b,rel = syms[s.removeprefix('.text.')]
            if dest==0x37c3960:
                require(len(b)==5 and b[0]==0xe9 and len(rel)==1 and rel[0]['offset']==1 and
                        rel[0]['kind']==4 and rel[0]['addend']==-4,'tree tail')
                _,_,jump = next(i for i in functions(paths,'next_tree') if i[0]==s.removeprefix('.text.'))
                tree = jump[0][1]
                require('btree..map..Iter' in tree and '4next17h' in tree,'tree iterator')
                info['tree_wrapper'] = dict(code=b.hex(),slots=rel,callee=tree.split('17h',1)[0])
                b,rel = syms[tree]
            body = t.body(dest)
            cmp = compare(b,body,rel) if len(b)==len(body) else None
            direct[hex(dest)] = dict(code=b.hex(),slots=rel,target_sha256=sha(body),
                                     native_length=len(body),comparison=cmp)
    expected = ([0x3d50270,0x6355830,0x37c3960,ELEM,0x41acea0,0x635de30,
                 0x141e264,0x635de30,0x63f0a50] if VA==SEQ else
                [0x3d50270,0x41cf6c0,0x41d35d0,0x41d3f60,0x635de30,
                 0x41ce910,0x41d31e0,0x41d4150,0x635de30,0x43bd910,
                 0x6481ff8,0x1681da0,0x635de30,0x63f0a50])
    require([r['target'] for r in bindings]==expected and len(names)==len(set(expected)),'targets')
    if VA == ELEM:
        for a,expected in {
            0x41d35d0:[0x3d50270,0x3d517e0,0x64df4a0,0x41c6110],
            0x41d31e0:[0x3d50540,0x3d51450,0x64df4a0,0x41c6610],
            0x41cf6c0:[0x3d50270,0x3d517e0,0x64df4a0,0x64e4d08,0x41c6110],
            0x41ce910:[0x3d50540,0x3d51450,0x64df4a0,0x64e4d08,0x41c6610],
        }.items():
            body = t.body(a)
            ops = operands(t.disassemble(a,body),a,a+len(body))
            require([x for ins,x in ops.values() if ins.mnemonic=='call']==expected,'element calls')
            direct[hex(a)]['native_calls'] = expected
    inputs = {k:sha((root/k).read_bytes()) for k in ['probe/app/src/main.rs','probe/fu/src/lib.rs',
              'probe/Cargo.lock','probe/Cargo.toml','rmps/src/encode.rs']}
    return code,slots,bindings,info,direct,inputs


def main(first,second):
    t = Target()
    print('RE-009 #3923 node #115',SHA)
    require(first.resolve()!=second.resolve(),'roots')
    parent = 0x3d36540
    edges = operands(t.disassemble(parent,t.body(parent)),parent,t.fdes[parent]['end'])
    require(t.read(0x7ba454,20)==b'user_to_display_name' and
            t.read(0x3d36565,5)==bytes.fromhex('ba14000000'),'key')
    require([(i.address,x) for i,x in edges.values()]==[
        (0x3d3655e,0x7ba454),(0x3d36576,0x41c6110),(0x3d36659,SEQ)],'parent edges')
    records, helpers, controls = [], {}, []
    source = b''
    for va in (SEQ,ELEM):
        one = extract(t,first,va)
        require(one==extract(t,second,va),'repeat compiler extraction')
        code,slots,bindings,info,direct,inputs = one
        native = t.body(va)
        n = len(native)
        require(len(code)==n,'extent')
        comparison = compare(code,native,slots)
        require(comparison['relocation_qualified'],'fixed bytes')
        same = [a for a,r in t.fdes.items() if r['end']-a==n]
        hits = [a for a in same if compare(code,t.body(a),slots)['relocation_qualified']]
        require(sorted(hits)==([SEQ] if va==SEQ else [0x227df20,ELEM]),'FDE census')
        print(hex(va),hex(va+n),'raw',comparison['raw_equal_bytes'],'fixed',
              comparison['equal_non_relocation_bytes'],'hits',list(map(hex,hits)),'of',len(same))
        print('two builds',sha(code),'native',sha(native))
        print('placed CIE/FDE, raw LSDA',*[len(info[k])//2 for k in ('placed_cie','placed_fde','lsda')])
        if va==ELEM:
            require(helpers[hex(ELEM)]['code']==code.hex() and
                    helpers[hex(ELEM)]['slots']==slots,'called element')
            del helpers[hex(ELEM)]
        for dest,d in direct.items():
            require(helpers.setdefault(dest,d)==d,'shared helper')
        mask = {r['offset']+j for r in slots for j in range(4)}
        for i in range(n):
            bad = bytearray(native)
            bad[i] ^= 1
            require(compare(code,bad,slots)['relocation_qualified']==(i in mask),'fixed control')
        for r in bindings:
            bad = bytearray(native)
            off = r['offset']
            bad[off] ^= 1
            require(operands(t.disassemble(va,bytes(bad)),va,va+n)[off][1]!=r['address'],'operand')
        for bad in (native[:-1],native+b'\0'):
            try:
                compare(code,bad,slots)
            except ValueError as e:
                require('extent' in str(e),'extent error')
            else:
                raise ValueError('extent control')
        print('rejected',n-len(mask),'fixed flips,',len(slots),'operand flips, short and long controls')
        records.append(dict(start=va,end=va+n,source_offset=len(source),source_body_sha256=sha(code),
                            target_body_sha256=sha(native),target=native.hex(),comparison=comparison,
                            relocations=slots,bindings=bindings,frame=t.fdes[va],hits=hits,
                            unwind_and_location=info))
        source += code
    for dest,d in helpers.items():
        ok = d['comparison'] and d['comparison']['relocation_qualified']
        print(dest,len(d['code'])//2,d['native_length'],ok)
    for variant in ('stride','hint'):
        for root in (first,second):
            paths = sorted((root/variant).glob('app-*.rcgu.o'))
            _,b,rs = find(paths)
            require(len(b)==660,'same-length control')
            cmp = compare(b,t.body(SEQ),[r for r,_ in rs])
            require(not cmp['relocation_qualified'],'changed layout')
            if variant=='hint':
                require(b[26:30]==bytes.fromhex('48833a02'),'tag width')
            record = dict(variant=variant,code=b.hex(),slots=[r for r,_ in rs],
                          comparison=cmp,source=sha((root/variant/'main.rs').read_bytes()))
            if root==first:
                controls.append(record)
                print(variant,len(b),len(cmp['non_relocation_difference_offsets']))
            else:
                require(record==controls[-1],'repeat control')
    doc = dict(node115=SHA,records=records,inputs=inputs,helpers=helpers,controls=controls)
    for name,blob in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',source)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
