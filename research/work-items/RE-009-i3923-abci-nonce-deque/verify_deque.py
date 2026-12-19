"""Check the checkpoint NonceSet value writers against the pinned ELF and two independent compiler outputs."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-009-i3923-abci-priority-tracker-field')
sys.path.insert(0,str(BASE))
from verify_pt import Target, SHA, functions, frame, sha, operands, require, compare

sys.path.insert(0,str(BASE.parent/'RE-009-i3923-abci-checkpoint-context'))
from verify_ctx import literals

PARENT = 0x413dae0
WRITERS = {
    0x41a3a60:(1077,0x3d50540,0x450ce90,0x41acd70,[0x226c0f0,0x41a3a60,0x52f8f80]),
    0x41a4c70:(668,0x3d50270,0x450bb10,0x41acea0,[0x226bb10,0x41a4c70,0x52fcf20]),
}


def metadata(t,paths,name,va):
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
        row = t.fdes[va]
        got = 0x64efa28
        require(t.relative[got]==0x5cad7b0 and len(t.body(t.relative[got]))>0,'personality target')
        cie, fde = (frame(lambda p,n:data[p:p+n],p) for p in (c,o))
        a,b = bytearray(cie),bytearray(fde)
        struct.pack_into('<i',a,19,got-row['cie']-19)
        struct.pack_into('<Ii',b,4,row['fde']+4-row['cie'],va-row['fde']-8)
        struct.pack_into('<i',b,17,row['lsda']-row['fde']-17)
        require(a==frame(t.read,row['cie']) and b==frame(t.read,row['fde']),'placed frames')
        table = lsda.data()
        require(table[:3]==bytes.fromhex('ffff01') and table[3]<128,'LSDA encoding')
        n = 4+table[3]
        require(n==21 and table[:n]==t.read(row['lsda'],n) and not any(table[n:]),'LSDA')
        return dict(placed_cie=a.hex(),placed_fde=b.hex(),lsda=table[:n].hex(),personality_slot=got)


def edges(t,va,body):
    return operands(t.disassemble(va,body),va,va+len(body))


def symbol(paths,name):
    (sym,code,refs), = functions(paths,name.removeprefix('.text.'))
    return sym,code,refs


def build(root,mode):
    paths = sorted((root/mode).glob('app-*.rcgu.o'))
    (_,parent,refs), = [x for x in functions(paths,'11collect_seq') if 'rmp_serde' in x[0]
                        and any('serialize_newtype_struct' in s for r,s in x[2])]
    pair = [(r['offset'],symbol(paths,s)) for r,s in refs if 'serialize_newtype_struct' in s]
    require(len(pair)==2 and pair[0][1][0]!=pair[1][1][0],'two newtype instantiations')
    return paths,parent,[r for r,_ in refs],pair


def extract(t,root):
    paths,parent,outer,pair = build(root,'base')
    old = BASE.parent/'RE-009-i3923-abci-nonce-set-sequence'
    require(parent==(old/'bodies.bin').read_bytes(),'same compiled parent')
    require(compare(parent,t.body(PARENT),outer)['relocation_qualified'],'outer sequence')
    calls = edges(t,PARENT,t.body(PARENT))
    controls = {}
    for mode in ('stride','width'):
        _,bad,_,items = build(root,mode)
        require(len(bad)=={'stride':1973,'width':2157}[mode],'outer negative control')
        controls[mode] = dict(length=len(bad),source=sha((root/mode/'main.rs').read_bytes()),
                              outer=sha(bad),children=[])
        for offset,(_,code,refs) in items:
            controls[mode]['children'].append(dict(code=code.hex(),slots=[r for r,s in refs]))
    records = []
    bodies = b''
    helpers = {}
    for va,(site,array,fold,end,hits) in WRITERS.items():
        index = int(site==1077)
        off,(name,b,refs) = pair[index]
        require(off==site and calls[off][1]==va and calls[off][0].mnemonic=='call','outer edge')
        native = t.body(va)
        slots = [r for r,s in refs]
        cmp = compare(b,native,slots)
        require(len(b)==556 and cmp['relocation_qualified'],'value body')
        matches = sorted(x for x,f in t.fdes.items() if f['end']-x==556 and
                         compare(b,t.body(x),slots)['relocation_qualified'])
        require(matches==hits,'fixed twins')
        targets = [array,0x6355830,fold,end,0x635de30,0x7c65df,0x141e264,0x635de30,0x63f0a50]
        roles = ['write_array_len','_rjem_malloc','Iterator$GT$8try_fold','SerializeSeq$GT$3end',
                 '_rjem_sdallocx','expected tuple','raw_vec12handle_error','_rjem_sdallocx','_Unwind_Resume']
        ops = edges(t,va,native)
        require(list(ops)==[r['offset'] for r in slots]==[196,235,340,393,439,473,519,544,552],'slots')
        bindings = []
        for (r,s),dest,role in zip(refs,targets,roles,strict=True):
            o = r['offset']
            ins,x = ops[o]
            kind = 2 if dest==0x7c65df else 4 if dest==x else 9
            require((r['kind'],r['width'],r['addend'],b[o:o+4])==(kind,4,-4,bytes(4)),'RELA')
            require((x if kind!=9 else t.relative[x])==dest,'destination')
            require(ins.mnemonic==('lea' if kind==2 else 'call'),'opcode')
            if kind==2:
                require(literals(paths,{s})[s]==role.encode()==t.read(dest,len(role)),'error literal')
            else:
                require(role in s,'symbol')
            if dest in (array,fold,end):
                if dest==fold:
                    require('vec_deque..iter..Iter' in s,'deque fold')
                _,h,f = symbol(paths,s)
                rel = [k for k,z in f]
                target = t.body(dest)
                test = compare(h,target,rel) if len(h)==len(target) else None
                require(bool(test and test['relocation_qualified'])==(dest!=fold),'helper result')
                helpers[hex(dest)] = dict(code=h.hex(),slots=rel,native_length=len(target),
                                          target_sha256=sha(target),comparison=test)
            bindings.append(dict(offset=o,site=ins.address,address=x,target=dest,role=role))
        covered = {r['offset']+i for r in slots for i in range(4)}
        for i in range(len(b)):
            bad = bytearray(native)
            bad[i] ^= 1
            require(compare(b,bad,slots)['relocation_qualified']==(i in covered),'fixed control')
        for row in bindings:
            bad = bytearray(native)
            o = row['offset']
            bad[o] ^= 1
            require(edges(t,va,bytes(bad))[o][1]!=row['address'],'slot control')
        for bad in (native[:-1],native+b'\0'):
            try:
                compare(b,bad,slots)
            except ValueError as exc:
                require('extent' in str(exc),'extent error')
            else:
                raise ValueError('extent control')
        for mode,control in controls.items():
            child = control['children'][index]
            test = compare(bytes.fromhex(child['code']),native,child['slots'])
            require(test['relocation_qualified']==(mode=='stride'),'inner control')
            child['comparison'] = test
        info = metadata(t,paths,name,va)
        records.append(dict(start=va,end=va+len(b),source_offset=len(bodies),source_body_sha256=sha(b),
                            target_body_sha256=sha(native),target=native.hex(),comparison=cmp,relocations=slots,
                            bindings=bindings,frame=t.fdes[va],unwind=info,parent_call=calls[off][0].address,
                            fixed_matches=matches))
        bodies += b
    inputs = {k:sha((root/k).read_bytes()) for k in ['base/main.rs','probe/fu/src/lib.rs',
              'probe/Cargo.lock','probe/Cargo.toml','rmps/src/encode.rs']}
    return dict(node115=SHA,records=records,inputs=inputs,helpers=helpers,controls=controls,
                parent_sha256=sha(parent)),bodies


def xrefs(t):
    # Count rel32 call and tail jump candidates only. Require the candidates
    # to coincide with decoded call instructions in the known parent.
    with open('artifacts/node/115/hl-node','rb') as f:
        sec = ELFFile(f).get_section_by_name('.text')
        data,base = sec.data(),sec['sh_addr']
    hits = []
    for op in (bytes([0xe8]),bytes([0xe9])):
        i = -1
        while (i:=data.find(op,i+1))>=0 and i+5<=len(data):
            dest = base+i+5+struct.unpack_from('<i',data,i+1)[0]
            if dest in WRITERS:
                hits.append((op.hex(),hex(base+i),hex(dest)))
    require(hits==[('e8','0x413dd7b','0x41a4c70'),('e8','0x413df14','0x41a3a60')],'direct sites')
    require(not set(WRITERS).intersection(t.relative.values()),'relative reference')
    print('rel32 candidates',hits,'no relative pointers')


def main(a,b):
    t = Target()
    print('RE-009 #3923 node #115',SHA)
    require(a.resolve()!=b.resolve(),'separate roots')
    xrefs(t)
    doc,blob = extract(t,a)
    require((doc,blob)==extract(t,b),'two builds')
    print('same outer symbol',doc['parent_sha256'])
    for r in doc['records']:
        cmp = r['comparison']
        print(hex(r['parent_call']),hex(r['start']),hex(r['end']),'raw',cmp['raw_equal_bytes'],
              'fixed',cmp['equal_non_relocation_bytes'],'matches',[hex(x) for x in r['fixed_matches']])
        print('placed CIE and FDE, raw LSDA',*[len(r['unwind'][k])//2 for k in ('placed_cie','placed_fde','lsda')])
    for name,h in doc['helpers'].items():
        print(name,len(h['code'])//2,h['native_length'],h['comparison'] and h['comparison']['relocation_qualified'])
    for name,test in doc['controls'].items():
        print(name,test['length'],[len(x['comparison']['non_relocation_difference_offsets']) for x in test['children']])
    print('rejected 1040 fixed flips, 18 destinations and four extent changes')
    for name,data in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',blob)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
