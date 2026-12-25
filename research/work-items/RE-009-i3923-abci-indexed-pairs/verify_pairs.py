"""Compare indexed checkpoint field sequences and the funding f64 element on #115."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,'research/work-items/RE-009-i3923-abci-priority-tracker-field')
from verify_pt import Target, SHA, functions, frame, sha, operands, require, compare, inspect

FUND, IMPACT, DTL, FLOAT = 0x412cf10, 0x413a310, 0x417ab80, 0x41d0f90
PAIRS = {FUND:0x41acbd0, IMPACT:0x41abd40, DTL:0x41ac410}
SEQ = 'SerializeSeq$GT$17serialize_element'
TUP = 'SerializeTuple$GT$17serialize_element'


def edges(t,va):
    return operands(t.disassemble(va,t.body(va)),va,t.fdes[va]['end'])


def callers(t):
    checks = []
    def edge(parent,site,op,dest,key=None):
        ins,x = [(i,d) for i,d in edges(t,parent).values() if i.address==site][0]
        require(x==dest and ins.mnemonic==op,'caller')
        if key:
            require(t.read(x,len(key))==key.encode(),'key')
        checks.append(dict(parent=parent,site=site,instruction=ins.bytes.hex(),dest=x,key=key))
    for addr,ptr,call,name in [
        (0x44da368,0x7d0d3e,0x44da37c,'multiplier'),
        (0x44da393,0x7d0d58,0x44da3a7,'interest_rate'),
        (0x44da3be,0x7d0d75,0x44da3d5,'clamp')]:
        edge(0x44da080,addr,'lea',ptr,'perp_to_funding_'+name)
        edge(0x44da080,call,'call',0x44fc820)
    edge(0x44fc820,0x44fc856,'jmp',FUND)
    edge(0x44da080,0x44da222,'lea',0x7d0cec,'override_impact_usd')
    edge(0x44da080,0x44da24b,'call',IMPACT)
    edge(0x3d2ed90,0x3d2ed9f,'lea',0x7b9960,'dtl')
    for site in (0x3d2ed94,0x3d2edd4):
        edge(0x3d2ed90,site,'je',DTL)
    for parent,a,b,value in [(PAIRS[FUND],0x41acc99,0x41accb2,FLOAT),
                             (PAIRS[IMPACT],0x41abe09,0x41abe22,0x41d2d10)]:
        edge(parent,a,'call',0x41d16b0)
        edge(parent,b,'call',value)
    edge(PAIRS[DTL],0x41ac4c0,'call',0x41cf6c0)
    edge(PAIRS[DTL],0x41ac4d9,'call',0x41d35d0)
    return checks


def unwind(t,paths,name,va):
    row = t.fdes[va]
    _,(cie,fde) = inspect(paths,name,set())
    a,b = bytearray(cie),bytearray(fde)
    require(b[8:12]==bytes(4),'unplaced code')
    struct.pack_into('<Ii',b,4,row['fde']+4-row['cie'],va-row['fde']-8)
    table = b''
    if va!=FLOAT:
        path, = [p for p in paths if ('.gcc_except_table.'+name).encode() in p.read_bytes()]
        with path.open('rb') as f:
            e = ELFFile(f)
            syms = e.get_section_by_name('.symtab')
            sym, = [s for s in syms.iter_symbols() if s.name==name and s['st_size']]
            rels = list(e.get_section_by_name('.rela.eh_frame').iter_relocations())
            def ref(r):
                return syms.get_symbol(r['r_info_sym'])
            pc, = [r for r in rels if ref(r)['st_shndx']==sym['st_shndx']]
            data = e.get_section_by_name('.eh_frame').data()
            o = pc['r_offset']-8
            c = o+4-struct.unpack_from('<I',data,o+4)[0]
            per, = [r for r in rels if r['r_offset']==c+19]
            exc, = [r for r in rels if r['r_offset']==o+17]
            require(all(r['r_info_type']==2 and r['r_addend']==0 for r in (per,exc,pc)),'PC32')
            require(ref(per).name=='DW.ref.rust_eh_personality','personality')
            sec = e.get_section(ref(exc)['st_shndx'])
            require(sec.name=='.gcc_except_table.'+name,'exception table')
            got = 0x64efa28
            require(t.relative[got]==0x5cad7b0,'personality slot')
            struct.pack_into('<i',a,19,got-row['cie']-19)
            struct.pack_into('<i',b,17,row['lsda']-row['fde']-17)
            raw = sec.data()
            table = raw[:21]
            require(table[:4]==bytes.fromhex('ffff0111') and table==t.read(row['lsda'],21)
                    and not any(raw[21:]),'LSDA')
    else:
        require(row['lsda'] is None,'no LSDA')
    require(a==frame(t.read,row['cie']) and b==frame(t.read,row['fde']),'placed frames')
    return dict(placed_cie=a.hex(),placed_fde=b.hex(),lsda=table.hex())


def graph(paths):
    writer, = [x for x in functions(paths,'Indexed') if any('11collect_seq' in s for r,s in x[2])]
    linked = [s.removeprefix('.text.') for r,s in writer[2] if '11collect_seq' in s]
    require(len(set(linked))==3,'three index instantiations')
    symbols = {}
    for k in ('11collect_seq',SEQ,TUP,'write_array_len','write_uint','13serialize_f64','SerializeSeq$GT$3end'):
        for name,b,refs in functions(paths,k):
            symbols[name] = (name,b,refs)
    def follow(sym,token):
        return [symbols[s.removeprefix('.text.')] for r,s in sym[2] if token in s]
    nodes = {va:symbols[name] for va,name in zip(PAIRS,linked,strict=True)}
    for va,pair in PAIRS.items():
        nodes[pair], = follow(nodes[va],SEQ)
    key,value = follow(nodes[PAIRS[FUND]],TUP)[:2]
    nodes[FLOAT] = value
    nodes[0x41d16b0] = key
    nodes[0x41d2d10] = follow(nodes[PAIRS[IMPACT]],TUP)[1]
    nodes[0x3d50270], = follow(nodes[FUND],'write_array_len')
    nodes[0x41acea0], = follow(nodes[FUND],'SerializeSeq$GT$3end')
    nodes[0x3d517e0] = follow(value,'write_uint')[0]
    return nodes,symbols


def symbols_for(root,mode):
    paths = sorted((root/mode).glob('app-*.rcgu.o'))
    nodes,symbols = graph(paths)
    if mode=='base':
        nodes[0x4199450] = symbols[nodes[FLOAT][2][-1][1].removeprefix('.text.')]
    return paths,nodes


def extract(t,root):
    paths,nodes = symbols_for(root,'base')
    result,helpers = {},{}
    for va,(name,code,refs) in nodes.items():
        native = t.body(va)
        slots = [r for r,s in refs]
        comparison = compare(code,native,slots) if len(code)==len(native) else None
        if va not in (*PAIRS,FLOAT):
            helpers[hex(va)] = dict(code=code.hex(),slots=slots,target_sha256=sha(native),
                                    native_length=len(native),comparison=comparison)
            continue
        require(comparison and comparison['relocation_qualified'],'fixed bytes')
        if va==FLOAT:
            expected = [(0x3d50270,'write_array_len'), (0x3d517e0,'write_uint'),
                        (0x635de30,'_rjem_sdallocx'), (0x4199450,'serialize_f64')]
        else:
            expected = [(0x3d50270,'write_array_len'), (0x6355830,'_rjem_malloc'),
                        (PAIRS[va],SEQ), (0x41acea0,'SerializeSeq$GT$3end'),
                        (0x635de30,'_rjem_sdallocx'), (0x141e264,'raw_vec12handle_error'),
                        (0x635de30,'_rjem_sdallocx'), (0x63f0a50,'_Unwind_Resume')]
        ops = edges(t,va)
        require(list(ops)==[r['offset'] for r in slots],'complete external operands')
        bindings = []
        for (r,s),(dest,role) in zip(refs,expected,strict=True):
            off = r['offset']
            ins,addr = ops[off]
            require(r['width']==4 and r['addend']==-4 and code[off:off+4]==bytes(4),'RELA')
            indirect = dest in (0x635de30,0x6355830,0x141e264)
            require(r['kind']==(9 if indirect else 4) and ins.mnemonic=='call','call encoding')
            require(role in s and (t.relative[addr] if indirect else addr)==dest,'target')
            if dest in nodes:
                require(s.removeprefix('.text.')==nodes[dest][0],'symbol binding')
            bindings.append(dict(site=ins.address,address=addr,target=dest,role=role,offset=off))
        result[va] = (code,slots,bindings,unwind(t,paths,name,va),comparison)
    inputs = {k:sha((root/k).read_bytes()) for k in ['probe/app/src/main.rs','probe/fu/src/lib.rs',
              'probe/Cargo.lock','probe/Cargo.toml','rmps/src/encode.rs','rmp/src/encode/dec.rs']}
    controls = []
    for mode,va in [('stride',DTL),('scalar',FLOAT)]:
        _,alt = symbols_for(root,mode)
        _,b,refs = alt[va]
        slots = [r for r,s in refs]
        cmp = compare(b,t.body(va),slots) if len(b)==len(t.body(va)) else None
        if mode=='stride':
            require(cmp and not cmp['relocation_qualified'],'dtl stride control')
        else:
            require(len(b)==310 and 'write_f32' in refs[-1][1],'f32 extent')
            require(alt[FUND][1]==nodes[FUND][1],'sequence alone cannot distinguish scalar')
        controls.append(dict(mode=mode,start=va,code=b.hex(),slots=slots,comparison=cmp,
                             source=sha((root/mode/'main.rs').read_bytes())))
    return result,helpers,inputs,controls


def main(first,second):
    t = Target()
    print('RE-009 #3923 node #115',SHA)
    refs = callers(t)
    require(first.resolve()!=second.resolve(),'distinct outputs')
    data = extract(t,first)
    require(data==extract(t,second),'two compiler builds')
    result,helpers,inputs,controls = data
    records = []
    source = b''
    for va,(code,slots,bindings,unwind_info,cmp) in result.items():
        native = t.body(va)
        n = len(native)
        same = [a for a,r in t.fdes.items() if r['end']-a==n]
        hits = sorted(a for a in same if compare(code,t.body(a),slots)['relocation_qualified'])
        require(va in hits and len(hits)=={FUND:6,IMPACT:6,DTL:3,FLOAT:1}[va],'FDE census')
        print(hex(va),hex(va+n),'raw',cmp['raw_equal_bytes'],'fixed',cmp['equal_non_relocation_bytes'],
              'hits',list(map(hex,hits)),'of',len(same))
        print('two builds',sha(code),'native',sha(native))
        print('placed CIE/FDE, raw LSDA',*[len(unwind_info[k])//2 for k in ('placed_cie','placed_fde','lsda')])
        mask = {r['offset']+j for r in slots for j in range(4)}
        for i in range(n):
            bad = bytearray(native)
            bad[i] ^= 1
            require(compare(code,bad,slots)['relocation_qualified']==(i in mask),'fixed control')
        for b in bindings:
            bad = bytearray(native)
            off = b['offset']
            bad[off] ^= 1
            require(operands(t.disassemble(va,bytes(bad)),va,va+n)[off][1]!=b['address'],'operand')
        for bad in (native[:-1],native+b'\0'):
            try:
                compare(code,bad,slots)
            except ValueError as e:
                require('extent' in str(e),'extent error')
            else:
                raise ValueError('extent control')
        print('rejected',n-len(mask),'fixed flips,',len(slots),'operand flips, short and long controls')
        records.append(dict(start=va,end=va+n,source_offset=len(source),source_body_sha256=sha(code),
                            target_body_sha256=sha(native),target=native.hex(),comparison=cmp,
                            relocations=slots,bindings=bindings,frame=t.fdes[va],hits=hits,unwind=unwind_info))
        source += code
    for a,d in helpers.items():
        print(a,len(d['code'])//2,d['native_length'],d['comparison'] and d['comparison']['relocation_qualified'])
    for c in controls:
        print(c['mode'],len(c['code'])//2,c['comparison'] and len(c['comparison']['non_relocation_difference_offsets']))
    doc = dict(node115=SHA,callers=refs,records=records,inputs=inputs,helpers=helpers,controls=controls)
    for name,blob in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',source)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
