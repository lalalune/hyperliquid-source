"""RE-010 #3920. Follow both bounds-failure edges into core and std."""
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
CAP = Path('research/work-items/RE-010-dex-cap-tree').resolve()
sys.path.insert(0,str(CAP))
import shared
from shared import args, display, e, g, require, digest, literal

# ELF VAs. GOTPCREL references except for the PLT and reserve calls.
SLOTS = {
    0x64df6a0: (0x1680c30, '6result13unwrap_failed'),
    0x64df4c0: (0x1680cab, '16panic_in_cleanup'),
    0x64e1f28: (0x1680e40, '26panic_nounwind_nobacktrace'),
    0x64e1f20: (0x1680d00, '18panic_nounwind_fmt'),
    0x64e0588: (0x1680e23, '19panic_cannot_unwind'),
    0x64e1f18: (0x1680c90, '14panic_nounwind'),
    0x64df6b8: (0x1680e80, '9panic_fmt'),
    0x64e1f30: (0x5c826c0, '17rust_begin_unwind'),
    0x64ec5d8: (0x5c78380, '26___rust_end_short_backtrace'),
    0x64df6f0: (0x1680500, '4core3fmt5write'),
}
LEAVES = {
    0x64df720:(0x167fa70,'9Formatter3pad'),
    0x64ec640:(0x5c9b316,'15panic_with_hook'),
    0x64df480:(0x6355830,'_rjem_malloc'),
    0x64df490:(0x141e251,'18handle_alloc_error'),
    0x64df4a0:(0x635de30,'_rjem_sdallocx'),
}
TABLES = {
    0x64c31c0: (32,0x5c743a0,0x5ca5f50,0x5caa170,0x5caa0d0,0x5cad600),
    0x64c3188: (16,0,0x5ca75c0,0x5ca6200,0x5ca61e0,0x5ca61f0),
    0x64c30f8: (24,0x5c74660,0x5ca92d0,0x5ca91b0,0x5cad2b0),
    0x64c4120: (24,0x5c74660,0x5ca55e0),
    0x64c3e20: (16,0,0x5ca55f0),
}


def definitions(out):
    funcs = {}
    for group in ('caps','std-*','core-*','libsupport-cap','tables','big'):
        for file in sorted(out.glob('caps.'+group+'.*.rcgu.o')):
            obj = e.ELFFile(e.io.BytesIO(file.read_bytes()))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:
                    continue
                sec = obj.get_section(sym['st_shndx'])
                require(sym['st_value']==0 and sym['st_size']==sec.data_size,'function extent')
                funcs.setdefault(sym.name,[]).append((obj,sec))
    return funcs


def projected(out,deps,split):
    cap = out/'caps.rs'
    original = cap.read_text(encoding="utf-8")
    shared.compose(out)
    src = (out/'guard.rs').read_text(encoding="utf-8")
    libs = []
    if split:
        begin = src.index('use std::collections')
        end = src.index('#[inline(never)]\npub fn guard',begin)
        lookup = src[begin:end].replace('type Key','pub type Key').replace(
            'type Approval','pub type Approval').replace('fn lookup','pub fn lookup')
        lookup += src[src.index('pub fn entry'):src.index('const _: ()')]
        src = (src[:begin]+'use tables::*;\n'+src[end:src.index('pub fn entry')]
               +src[src.index('const _: ()'):])
        if split >= 2:
            large = lookup[:lookup.index('pub enum Entries')] + """
pub fn get<'a>(m: &'a BTreeMap<Key, Approval>, key: &Key) -> Option<&'a Approval> {
    m.get(key)
}
"""
            (out/'big.rs').write_text(large, encoding="utf-8")
            e.subprocess.run(['rustc','+1.95.0','--edition=2024','-Awarnings','-O',
                              '-Coverflow-checks=yes','-Ccodegen-units=3','-Cembed-bitcode=yes',
                              '--crate-type=rlib','big.rs'],cwd=out,check=True)
            libs = ['--extern','big=libbig.rlib','-L','.']
            require(lookup.count('=> m.get(key)') == 1,'large lookup')
            lookup = lookup.replace('=> m.get(key)', '=> big::get(m,key)')
        (out/'tables.rs').write_text(lookup.replace('#[inline(never)]\npub fn find',
                                                  '#[inline(always)]\npub fn find'), encoding="utf-8")
        e.subprocess.run(['rustc','+1.95.0','--edition=2024','-Awarnings','-O',
                          '-Coverflow-checks=yes','-Ccodegen-units=3','-Cembed-bitcode=yes',
                          '--crate-type=rlib','tables.rs']+libs,cwd=out,check=True)
        libs += ['--extern','tables=libtables.rlib']
    else:
        src = src.replace('fn lookup','#[inline(always)] fn lookup')
    src = src.replace('#[inline(never)]\npub fn find','#[inline(always)]\npub fn find')
    alloc = original[original.index('mod allocator'):original.index('#[repr(C)]')]
    main = original[original.index('fn main()'):original.index("fn take<")]
    main = main.replace('fn main() {','''fn main() {
    std::hint::black_box(entry as *const ());
    std::hint::black_box(guard as *const ());''')
    if split == 3:
        from iter import MATCH
        require(src.count('updates.iter().into_iter()')==1,'iterator borrow')
        src = src.replace('updates.iter().into_iter()',MATCH)
    cap.write_text(src+alloc+main, encoding="utf-8")
    getter = out/'l1/src/dex_registry/clearinghouses.rs'
    getter.write_text(getter.read_text(encoding="utf-8").split('#[inline(always)]')[0]+'''#[inline(always)]
pub fn lookup(houses: &mut [House], pdi: usize) -> &mut House {
    let candidate = houses.get_mut(pdi); use Failure::UnknownPdi;
    if let Some(house) = candidate { let error = UnknownPdi; drop(error); house } else {
                Err(UnknownPdi).unwrap()
    }
}
''', encoding="utf-8")
    jem, = deps[0].glob('libtikv_jemallocator-*.rlib')
    flags = ['rustc','+1.95.0','--edition=2024','-Awarnings','-Copt-level=3',
             '-Coverflow-checks=yes',f'-Ccodegen-units={7 if split >= 2 else 16}','-Csave-temps','-Clto=thin',
             f'-Cllvm-args=-import-instr-limit={70 if split >= 2 else 57}','--emit=link']
    for dep in deps:
        flags += ['-L','dependency='+str(dep)]
    e.subprocess.run(flags+libs+['--extern','support=libsupport-cap.rlib','--extern',
                     'tikv_jemallocator='+str(jem),'caps.rs'],cwd=out,check=True)
    sources = [cap,getter]+([out/'tables.rs'] if split else [])
    if split >= 2:
        sources.append(out/'big.rs')
    return [digest(path.read_bytes()) for path in sources]


def code(name):
    return name.removeprefix('.text.').removeprefix('unlikely.')


def trace(node,frames,relative,funcs,roots):
    records,tables,assigned = {},{},{}
    pending = list(roots)

    def vtable(o,t,addr):
        size,drop,*methods = TABLES[addr]
        raw = e.read(node,addr,24+8*len(methods),'.data.rel.ro')
        require(raw==t.data()==e.struct.pack('<QQQ',0,size,8)+bytes(8*len(methods)),'layout')
        expected = {i*8+24:v for i,v in enumerate(methods)}
        if drop:
            expected[0] = drop
        slots = {i:relative[addr+i] for i in range(0,len(raw),8) if addr+i in relative}
        require(slots==expected,'vtable targets')
        for offset in slots:
            shifted = dict(slots)
            shifted[offset] += 1
            require(shifted!=expected and raw==t.data(),'redirected vtable')
        items = []
        for pos,k,a,label,_ in e.relas(o,t):
            require((k,a)==(1,0),'absolute slot')
            va = expected.pop(pos)
            pending.append((va,code(label)))
            items.append([pos,va,label])
        row = dict(data=raw.hex(),slots=items)
        require(not expected and tables.setdefault(hex(addr),row)==row,'table reuse')

    while pending:
        va,name = pending.pop()
        require(assigned.setdefault(name,va)==va,'inconsistent symbol')
        if hex(va) in records:
            require(records[hex(va)]['symbol']==name,'alias')
            continue
        (o,t), = funcs[name]
        frame = frames[va]
        raw = e.read(node,va,frame['end']-va,'.text')
        src = t.data()
        require(len(raw)==len(src),('size',hex(va)))
        placed = bytearray(src)
        tab = o.get_section_by_name('.rela'+t.name)
        fields = []
        for r in tab.iter_relocations() if tab else ():
            sym = o.get_section(tab['sh_link']).get_symbol(r['r_info_sym'])
            ndx = sym['st_shndx']
            ref = o.get_section(ndx) if isinstance(ndx,int) else None
            label = sym.name or ref.name
            off,k,a = r['r_offset'],r['r_info_type'],r['r_addend']
            dst = e.destination(raw,va,off)
            require(src[off:off+4]==bytes(4) and a==-4 and k in (2,4,9),'RELA')
            f = dict(offset=off,width=4,kind=k,addend=a,symbol=label,destination=dst)
            if k==9:
                if dst==0x64dfb50:
                    require(label=='memcmp' and ndx=='SHN_UNDEF' and va in (g.TREE,g.FIND),'memcmp')
                elif dst==0x64df508:
                    require(label=='memcpy' and ndx=='SHN_UNDEF','memcpy')
                else:
                    entry,part = (SLOTS | LEAVES)[dst]
                    require(entry in frames and relative[dst]==entry and part in label,'GOT')
                    f['referent'] = entry
                    if dst in SLOTS:
                        pending.append((entry,label))
            elif k==4:
                if dst==0x5c812d0:
                    require('panic_handler' in label,'panic')
                    pending.append((dst,code(label)))
                elif dst==0x5c7f850:
                    require('do_reserve_and_handle' in label and dst in frames,'reserve')
                else:
                    require(dst==0x63f0a50 and label=='_Unwind_Resume','resume')
            elif dst in TABLES:
                vtable(o,ref,dst)
            elif dst in (0x1687590,0x1687260):
                require(va==0x1680c30 and ref.name.startswith('.text.'),'unwrap formatter')
                pending.append((dst,code(label)))
            elif dst in (0x6407a20,0x6407a38):
                loc = literal(o,ref,node,dst,relative)
                require(loc[1:3]==[225 if dst==0x6407a20 else 233,5], 'panic Location')
                f['location'] = loc
            else:
                start = sym['st_value']
                n = sym['st_size'] or ref.data_size
                data = ref.data()[start:start+n]
                require(ref.name.startswith('.rodata') and n>0 and len(data)==n and
                        data==e.read(node,dst,n,'.rodata'),'literal')
                f.update(data=data.hex(),source_offset=start)
            fields.append(f)
            e.struct.pack_into('<i',placed,off,dst+a-va-off)
        result = e.bp.compare(src,raw,fields)
        require(placed==raw and result['relocation_qualified'],('place',hex(va)))
        require(not e.bp.compare(src,bytes([raw[0]^1])+raw[1:],fields)['relocation_qualified'],'opcode')
        for i,f in enumerate(fields):
            bad = bytearray(raw)
            bad[f['offset']] ^= 1
            require(bad!=placed and e.bp.compare(src,bad,fields)['relocation_qualified'],'redirect')
            require(not e.bp.compare(src,raw,fields[:i]+fields[i+1:])['relocation_qualified'],'missing')
        records[hex(va)] = dict(symbol=name,frame=frame,fields=fields,body=src.hex(),
                                target=digest(raw),raw_equal=result['raw_equal_bytes'],
                                unwind=e.unwind(node,frame,name,o,t))
        print(hex(va),len(src),result['raw_equal_bytes'],len(fields))
    require(set(tables)==set(map(hex,TABLES)),'missing vtables')
    return dict(records=records,tables=tables)


def callees(node, frames, funcs, apply):
    # Preserve the mismatched definitions at their actual lengths. Both
    # placements use the same object, with different callee assignments.
    failures = {}
    for pos,part in ((0x106,'6remove'),(0x176,'4step'),(0x202,'6insert'),(0x2c7,'10dying_next')):
        label = code(apply[pos][3])
        require(part in label and apply[pos][1:3]==(4,-4),'cap edge')
        (o,t), = funcs[label]
        for va in e.PINS[pos][2:]:
            frame = frames[va]
            raw = e.read(node,va,frame['end']-va,'.text')
            require(t.data_size!=len(raw),'unexpected extent match')
            failures[hex(va)] = dict(frame=frame,symbol=label,source_length=t.data_size,
                                     source=digest(t.data()),target=digest(raw),operand=pos)
            print('unmatched',hex(va),t.data_size,len(raw))
    return dict(unmatched=failures)


def map_cleanup(node,frames,funcs,apply):
    drop = code(apply[0x330][3])
    (obj,sec), = funcs[drop]
    release,advance = e.relas(obj,sec)
    require(release[:4]==(98,9,-4,'_rjem_sdallocx') and advance[:3]==(151,4,-4)
            and advance[3]==apply[0x2c7][3], 'map cleanup')
    matches = {}
    for va,callee in zip(e.PINS[0x330][2:],e.PINS[0x2c7][2:],strict=True):
        frame = frames[va]
        raw = e.read(node,va,frame['end']-va,'.text')
        placed = bytearray(sec.data())
        fields = []
        for (off,kind,add,sym,_),dst in ((release,0x64df4a0),(advance,callee)):
            require(placed[off:off+4]==bytes(4),'map field')
            e.struct.pack_into('<i',placed,off,dst+add-va-off)
            fields.append(dict(offset=off,kind=kind,addend=add,width=4,symbol=sym,destination=dst))
        result = e.bp.compare(sec.data(),raw,fields)
        require(placed==raw and result['relocation_qualified'],'map drop')
        require(not e.bp.compare(sec.data(),raw,fields[:1])['relocation_qualified'],'map omit')
        require(not e.bp.compare(sec.data(),bytes([raw[0]^1])+raw[1:],fields)['relocation_qualified'],
                'map opcode')
        matches[hex(va)] = dict(frame=frame,fields=fields,symbol=drop,body=sec.data().hex(),
                                target=digest(raw),raw_equal=result['raw_equal_bytes'],
                                unwind=e.unwind(node,frame,drop,obj,sec))
        print(hex(va),len(raw),result['raw_equal_bytes'],len(fields))
    return matches


def diagnostic(node,frames,funcs,path):
    # The existing #3912 decoder checks each dispatch cell and all 596
    # operands against the target, including literal contents.
    fmt = display.fmt
    img,rows,targets,lo,end,cases,bad,_ = fmt.target.build(node.stream.getvalue())
    require((lo,end,cases,bad)==(0x46ef710,0x46f312f,12540,0),'Display target')
    adapter = path['0x46dd810']['symbol']
    edge, = e.relas(*funcs[adapter][0])
    name = edge[3]
    require('support..L1Error$u20$as$u20$core..fmt..Display' in name,'Display edge')
    (obj,sec), = funcs[name]
    body = sec.data()
    prior = json.loads((CAP/'display.json').read_text(encoding="utf-8"))['display']
    require(digest(body)==prior['source'],'Display source')
    syms = obj.get_section_by_name('.symtab')
    table = fmt.verify_table(obj,syms,name,targets,img)
    fields = fmt.bindings(obj,syms,sec,img,rows)
    raw = img.read(lo,len(body))
    require(fmt.place(body,fields)==raw and table==prior['table'],'Display placement')
    result = fmt.compare(body,raw,fields)
    require(result['relocation_qualified'] and result['non_relocation_bytes']==12495,'Display mask')
    for field,old in zip(fields,prior['fields'],strict=True):
        require(all(field[k]==old[k] for k in ('offset','kind','addend','destination','width')),
                'Display field')
        field['destination'] += 1
        require(fmt.place(body,fields)!=raw,'Display redirect')
        field['destination'] -= 1
    print(hex(lo),len(body),result['raw_equal_bytes'],len(fields))
    return dict(symbol=name,frame=frames[lo],target=digest(raw),source=digest(body),
                raw_equal=result['raw_equal_bytes'],table=table,
                bindings=digest(json.dumps(fields,sort_keys=True).encode()),
                unwind=e.unwind(node,frames[lo],name,obj,sec))


def compare(out, node, frames, relative, joint):
    funcs = definitions(out)
    def get(part):
        name, = [s for s in funcs if part in s]
        entry, = funcs[name]
        return entry
    obj,sec = get('4caps5apply17h')
    require(sec.data()==(CAP.parent/'RE-010-dex-cap-apply/bodies.bin').read_bytes(),'apply')
    apply = {r[0]:r for r in e.relas(obj,sec)}
    e.check_data(obj,node,apply)
    roots = []
    for pos in (0x30d,0x324,0x33e):
        r = apply[pos]
        slot = e.PINS[pos][2]
        va,frag = SLOTS[slot]
        require(r[1:3]==(9,-4) and frag in r[3] and relative[slot]==va,'caller symbol')
        roots.append((va,r[3]))
    guard,body = get('4caps5guard17h')
    fields = {r[0]:r for r in e.relas(guard,body)}
    require(guard is obj and frames[g.START]['end']-g.START==433,'guard and apply CGU')
    if joint:
        require(body.data()==(shared.GUARD/'bodies.bin').read_bytes(),'guard text')
        require(list(fields)==list(g.PINS),'guard fields')
        for pos,(_,kind,dst) in g.PINS.items():
            require(fields[pos][1:3]==(kind,-4),'guard relocation')
        offsets = (0x3e,0xbf,0xe9,0x172,0x179,0x180,0x190,0x19f,0x1a7,0x1ad)
    else:
        require(body.data_size==435,'guard negative')
        offsets = (0x36,0xb0,0xe3,0x178,0x17f,0x186,0x194,0x1a1,0x1a9,0x1af)
    require(tuple(fields)==offsets,'guard edge positions')
    drop,tree,find,msg,vt,loc,unwrap,cleanup,resume,panic = offsets
    require(fields[vt][4].name==apply[0x2f6][4].name and
            fields[msg][4].name==apply[0x2ef][4].name,'common vtable and message')
    require(literal(guard,fields[loc][4],node,0x648b990,relative)[1:3]==[11,29],'read')
    require(literal(obj,apply[0x2fd][4],node,0x648b9a8,relative)[1:3]==[17,33],'write')
    for a,b in ((drop,0x1c2),(cleanup,0x31c),(unwrap,0x30d),(panic,0x324),(resume,0x338)):
        require(fields[a][1:4]==apply[b][1:4], 'guard and cap callees')
    for off,va,frag in ((tree,g.TREE,'11search_tree'),(find,g.FIND,'16binary_search_by')):
        require(fields[off][1:3]==(4,-4) and frag in fields[off][3],'search')
        roots.append((va,fields[off][3]))
    projection = dict(body=body.data().hex(),frame=frames[g.START],
                      fields=[r[:4] for r in fields.values()])
    print('guard',len(body.data()),'target 433')
    if joint:
        raw = e.read(node,g.START,433,'.text')
        placed = bytearray(body.data())
        masks = []
        for pos,(_,kind,dst) in g.PINS.items():
            require(placed[pos:pos+4]==bytes(4),'nonzero unplaced operand')
            e.struct.pack_into('<i',placed,pos,dst-g.START-pos-4)
            masks.append(dict(offset=pos,kind=kind,width=4,addend=-4,destination=dst))
        result = e.bp.compare(body.data(),raw,masks)
        require(placed==raw and result['relocation_qualified'],'guard placement')
        require(not e.bp.compare(body.data(),raw,masks[1:])['relocation_qualified'],'guard omit')
        require(not e.bp.compare(body.data(),bytes([raw[0]^1])+raw[1:],masks)['relocation_qualified'],
                'guard opcode')
        name, = [n for n in funcs if '4caps5guard17h' in n]
        projection.update(symbol=name,raw_equal=result['raw_equal_bytes'],target=digest(raw),
                          masks=masks,unwind=e.unwind(node,frames[g.START],name,guard,body))
        print(hex(g.START),len(raw),projection['raw_equal'],len(masks))
    _,display_body = get('support..L1Error$u20$as$u20$core..fmt..Display')
    require(display_body.data_size==14879,'Display extent only')
    path = e.compare(node,frames,relative,funcs,display_body.data_size)
    print('apply and error',len(path),'Display extent',display_body.data_size)
    graph = trace(node,frames,relative,funcs,roots)
    require(len(graph['records'])==30,'reachable set')
    residual = {}
    if joint == 1:
        residual = callees(node,frames,funcs,apply)
    if joint >= 2:
        from maps import follow
        residual = follow(node,frames,relative,funcs,apply)
    if joint:
        residual["map_cleanup"] = map_cleanup(node,frames,funcs,apply)
        residual["diagnostic"] = diagnostic(node,frames,funcs,path)
    return dict(**residual,admission=projection,apply=path,display_size=display_body.data_size,**graph)


def run(cache):
    data = e.BINARY_PATH.read_bytes()
    require(digest(data)==e.EXPECTED_BINARY_SHA256,'#115')
    print(digest(data))
    node = e.ELFFile(e.io.BytesIO(data))
    frames = {f['start']:f for f in e.eh_frame_records(data)[1]}
    g.inspect_target(node,frames)
    (guard,admission), *_ = g.build(node,frames)
    require(guard==(shared.GUARD/'bodies.bin').read_bytes() and
            admission['comparison']['relocation_qualified'],'separate guard reference')
    relative = {o:a for o,t,a in e.struct.iter_unpack('<QQq',node.get_section_by_name('.rela.dyn').data()) if t==8}
    require(all(relative[a]==v for a,v in g.LINKS.items()),'approval slots')
    dyn = node.get_section_by_name('.dynsym')
    refs = [(r['r_info_type'],r['r_addend'],dyn.get_symbol(r['r_info_sym']).name)
            for r in node.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df508]
    require(refs==[(6,0,'memcpy')],'memcpy import')
    deps = (e.dependencies(cache),args.chrono_deps(cache),args.primitive_deps(cache))
    prior = json.loads((CAP/'args.json').read_text(encoding="utf-8"))
    results = []
    for _ in range(2):
        with e.tempfile.TemporaryDirectory(dir=cache) as tmp:
            base = Path(tmp)
            _,inputs = e.build(base,deps[0],True,args.source(display.model(True),True),*deps[1:],16)
            require(inputs==prior['inputs'],'source')
            runs = []
            sources = []
            for split in (0,1,2,3):
                with e.tempfile.TemporaryDirectory(dir=base) as temp:
                    out = Path(temp)
                    for name in ('caps.rs','l1_map.rs','libsupport-cap.rlib'):
                        e.shutil.copyfile(base/name,out/name)
                    for name in ('base','l1'):
                        e.shutil.copytree(base/name,out/name)
                    sources.extend(projected(out,deps,split))
                    runs.append(compare(out,node,frames,relative,split))
            control,candidate,lower,upper = runs
            for key in ('records','apply'):
                for va,row in control[key].items():
                    new = candidate[key][va]
                    require(all(row[k]==new[k] for k in ('frame','fields','body','target','raw_equal')),
                            ('changed record',va))
            require(candidate['tables']==control['tables'],'changed payload tables')
            for maps in (lower,upper):
                for key in ('records','apply','map_cleanup'):
                    for va,row in candidate[key].items():
                        new = maps[key][va]
                        require(all(row[k]==new[k] for k in ('frame','body','target','raw_equal')),
                                ('changed map build',va))
                require(candidate['tables']==maps['tables'],'changed map tables')
            expected = set()
            for i,case in enumerate((lower,upper)):
                ref = json.loads((CAP/'tree.json').read_text(encoding="utf-8"))['groups'][i]
                root,remove,insert = (hex(e.PINS[pos][i+2]) for pos in (0x330,0x106,0x202))
                required = set(ref['matches']) - {root,hex(e.STARTS[i])}
                expected.update(required)
                require(required <= case['operations'].keys() and len(required)==15,'map closure')
                require(remove in case['operations'] and insert in case['operations'],'both calls')
                require(len(case['operations'])==22 and len(case['unmatched'])==11,'map totals')
            require(set(lower['operations']) | set(upper['operations']) == expected,'map union')
            rows = candidate['records']
            old = set(rows).intersection(prior['matches'])
            require(old=={'0x1680500','0x1680e80','0x1687260','0x1687590'} and
                    all(prior['matches'][v]['body']==rows[v]['body'] for v in old),'overlap')
            results.append(dict(inputs=inputs+sources,control=control,joint=candidate,lower=lower,upper=upper))
    require(results[0]==results[1],'repeat')
    return json.dumps(dict(node115=digest(data),guard=admission,**results[0]),sort_keys=True)+'\n'


if __name__=='__main__':
    result = run(Path(sys.argv[1]).resolve())
    path = HERE/'records.json'
    if sys.argv[2:]==['--write']:
        path.write_text(result, encoding="utf-8")
    require(path.read_text(encoding="utf-8")==result,'records')
    print('PASS two builds per configuration')
