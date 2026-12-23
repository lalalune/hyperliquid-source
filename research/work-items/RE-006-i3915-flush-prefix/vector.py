"""RE-006 #3915. Follow the actual relocations for Many and iterator cleanup."""
from replay import (check, reject, digest, frame, ROOT, HERE2, HERE, NODE, Path, CASES,
                    sources, compare, unwind, decode, io, ELFFile, subprocess, tempfile,
                    eh_frame_records, json, struct)
import argparse


def source(cfg):
    code = sources(cfg=='spot').split('// MIT. RE-006 #3915. Compiled')[0]
    query = (HERE2/'query.rs').read_text()
    query = (query[query.index('#[repr(C)]\npub struct Enriched'):query.index('macro_rules! project')]
             + (HERE2/'project.rs').read_text() + query[query.index('// MIT. Unlinked'):])
    if cfg=='perp':
        query = (query.replace('Small(Small)', 'Small([u64; 9])')
                 .replace('meta: &Metadata|','side: u8|').replace('let side = meta.3;', '')
                 .replace('ManuallyDrop::into_inner(ManuallyDrop::new(project!(e, enrich)))',
                          'project!(e, enrich)'))
    return code + query + """
#[unsafe(no_mangle)]
pub fn expose_input() -> unsafe fn(*mut Incoming) {
    std::ptr::drop_in_place::<Incoming>
}
"""


def collect(d):
    objects = {}
    for path in sorted(d.glob('batch.batch*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        tab = obj.get_section_by_name('.symtab')
        def label(s):
            name = s.name or obj.get_section(s['st_shndx']).name
            if s['st_info']['bind']=='STB_LOCAL':
                return path.name+':'+obj.get_section(s['st_shndx']).name
            return name
        def rels(sec):
            r = obj.get_section_by_name('.rela'+sec.name)
            check(r['sh_info']==obj.get_section_index(sec.name),'relocation section')
            return [[x['r_offset'],x['r_info_type'],x['r_addend'],label(tab.get_symbol(x['r_info_sym']))]
                    for x in r.iter_relocations()]
        for s in tab.iter_symbols():
            if s['st_info']['type']!='STT_FUNC' or not s['st_size']:
                continue
            if s.name not in ('low','high','expose_input') and not any(x in s.name for x in
                    ('batch..Entry','batch..Incoming','vec..into_iter..IntoIter','batch..Owned','batch..payload..Owned',
                     'batch..Node$GT$17','batch..Child$GT$17')):
                continue
            sec = obj.get_section(s['st_shndx'])
            k = label(s)
            check(k not in objects and s['st_value']==0 and s['st_size']==sec.data_size,'extent')
            table = obj.get_section_by_name('.rodata.'+sec.name[6:])
            table_record = None
            if table:
                links = rels(table)
                if 'batch..Incoming$GT$17' in s.name:
                    check(all(t==path.name+':'+sec.name for p0,k0,b,t in links),'self table')
                table_record = table.data(),links
            objects[k] = sec.data(),rels(sec),frame(obj,sec,tab),table_record
    return objects


def build(cfg,units=3,owned=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        d = Path(tmp)
        code = source(cfg)
        if owned in ('variant','recursive'):
            code = (code.replace('Nested(Detailed)','Nested(OwnedDetailed)')
                    .replace('Event(Event)','Event(OwnedEvent)')+(HERE2/'variant.rs').read_text())
            if owned=='variant':
                node = 'pub struct Node(String, String, Vec<Node>, String, [u64; 9]);'
                check(code.count(node)==1,'root type')
                code = code.replace(node, node.replace('Vec<Node>', 'Vec<Child>')+'\n'
                                    '#[repr(C)]\n'+node.replace('Node','Child'))
                code += (HERE2/'child.rs').read_text()
        elif owned:
            code = (code.replace('Nested(Detailed)','Nested(Owned<Detailed>)')
                    .replace('Event(Event)','Event(Owned<Event>)')+(HERE2/'owned.rs').read_text())
        (d/'batch.rs').write_text(code)
        cmd = ['rustc','+1.95.0','--edition=2024','--cfg',cfg,'--cfg','optional']
        host = ((HERE/'paths.rs').read_text()
                .replace('Metadata(31, [1; 36])','Metadata(31, 1, 1, 1, [1; 33])')
                .replace('flush(&mut list,','flush(std::mem::take(&mut list),')
                .replace('-> [u64; 2] {','-> (u64, u64) {').replace('[i, 98]','(i, 98)'))
        (d/'test.rs').write_text(code+host)
        subprocess.run(cmd+['--test','test.rs','-o','test'],cwd=d,check=True)
        expected = 2 + int(bool(owned)) + int(owned=='variant')
        report = subprocess.check_output(['./test','--test-threads=1'],cwd=d)
        check(f'test result: ok. {expected} passed; 0 failed'.encode() in report,'host')
        subprocess.run(cmd+['-Copt-level=3','-Coverflow-checks=yes','-Crelocation-model=pie',
                            '--crate-type=rlib',f'-Ccodegen-units={units}','-Cllvm-args=-threads=3',
                            '-Csave-temps','batch.rs'],cwd=d,check=True)
        return collect(d)


def link(rows, offsets, text):
    hits = [(p,t) for p,k,a,t in rows if text in t and (k,a)==(4,-4)]
    check([p for p,_ in hits]==offsets and len({t for _,t in hits})==1, text)
    return hits[0][1]


def dispatch(code,base,table,addr,rels,cfg,vec,it,event='Event'):
    from tail import targets
    ins = decode(code,base)
    data,links = table
    entries = targets(data,[r[:3] for r in links],base,addr,ins)
    perp = cfg=='perp'
    shift = int(not base and perp)
    if shift:
        check(ins[0x998].mnemonic=='dec' and ins[0x998].op_str=='rax','index')
    payload,remaining = ((0x668,0x58) if perp else (0x530,0x78)) if base else (
        (0xc8,0x30) if perp else (0x3d0,0x58))
    def call(pc,offset,symbol):
        i = ins[pc]
        check(i.mnemonic=='lea' and i.op_str==f'rdi, [rsp + {offset:#x}]','argument')
        pc += i.size
        i = ins[pc]
        check(i.mnemonic=='call' and i.size==5 and i.bytes[0]==0xe8,'direct call')
        if base:
            check(i.operands[0].imm==symbol,'callee')
        else:
            name, = [t for p,k,a,t in rels if (p,k,a)==(pc+1,4,-4)]
            check(name==symbol or (symbol=='Event' and 'batch..Event$GT$' in name),'PLT32')
        return pc
    result = []
    for slot,sym in [(3,vec),(5,0x5955290 if base else event)]:
        pc = entries[9+slot-shift]
        i = ins[pc]
        check(i.mnemonic=='cmp' and i.op_str.startswith('byte ptr [rsp + ')
              and i.op_str.endswith('], 0'),'flag')
        j = ins[pc+i.size]
        check(j.mnemonic=='je','skip')
        first = pc+i.size+j.size
        other = j.operands[0].imm-base
        release = call(first,payload,sym)
        skip = call(other,remaining,it)
        back = ins[release+5]
        check(back.mnemonic=='jmp' and back.operands[0].imm-base==other,'rejoin')
        reject(call,first,payload+8,sym)
        reject(call,first,payload,it)
        reject(call,other,remaining+8,it)
        reject(call,other,remaining,sym)
        result.append(dict(slot=slot,index=slot-shift,flag=hex(pc),release=hex(release),
                           resume=hex(skip),paths=[[hex(x),ins[x].bytes.hex(),ins[x].op_str]
                           for x in (pc,pc+i.size,first,release,release+5,other,skip)]))
    print('slots 3 and 5',*[r['release'] for r in result],'iterator',result[0]['resume'])
    return result


def place(raw,rels,va,original,entry,table,iterator_target,owned=None):
    check(len(raw)==len(original),'extent')
    out = bytearray(raw)
    slots = set()
    bindings = []
    for p,k,b,name in rels:
        labels = [
            ('_rjem_sdallocx',9,0x64df4a0),('panic_in_cleanup',9,0x64df4c0),
            ('_Unwind_Resume',4,0x63f0a50),('batch..Entry$GT$17',4,entry),
            ('batch..Detailed$GT$17',4,0x59545c0),('batch..Event$GT$17',4,0x5955290),
            ('10dying_next17',4,0x51dcf80),('.rodata.',2,table),
            ('drop_in_place$LT$batch..Incoming$GT$17',4,iterator_target)]
        matches = [a for key,kind,a in labels if kind==k and key in name]
        if owned and k==4 and name in owned:
            matches.append(owned[name])
        check(len(matches)==1 and b==-4 and 0<=p<=len(raw)-4 and raw[p:p+4]==bytes(4)
              and not slots.intersection(range(p,p+4)),'field')
        slots.update(range(p,p+4))
        struct.pack_into('<i',out,p,matches[0]+b-(va+p))
        bindings.append(hex(matches[0]))
    check(out==original,'placed')
    for p,_,_,_ in rels:
        mutant = bytearray(out)
        mutant[p] ^= 4
        reject(check,mutant==original,'binding bit')
    return dict(destinations=bindings,placed_hash=digest(out),non_field_bytes=len(raw)-len(slots))


def switch(tab,sym,va,address,read):
    raw,links = tab
    check(raw==bytes(32) and [(p,k,t) for p,k,_,t in links]==[(p,2,sym) for p in range(0,32,4)],
          'eight PC32 fields')
    out = b''.join(struct.pack('<i',va+a-(address+p)) for p,k,a,t in links)
    check(read(address,32)==out,'incoming switch')
    return dict(va=hex(address),raw=raw.hex(),links=links,placed=out.hex())


def call_ranges(parts,role,raw):
    from replay import sites
    lsda = parts[2]
    _,rows = sites(lsda)
    pcs = {'vector':(0x30,0x90),'iterator':(0x40,0x8f),
           'input':(0x1a4,0x40f),'exposed':(0x1a4,0x40f),'called':(0x123,)}[role]
    pads = {'vector':[(113,0),(188,1)],'iterator':[(120,0),(188,1)],
            'input':[(1013,0),(1085,1)],'exposed':[(1013,0),(1085,1)],'called':[]}[role]
    def covering(pc):
        return [(pad,act) for start,n,pad,act in rows if start<=pc and pc+5<=start+n]
    for j,pc in enumerate(pcs):
        check(raw[pc]==0xe8,'call opcode')
        if role=='called':
            check(covering(pc)==[] and rows[0][0]==389 and len(rows)==8,'uncovered entry')
        else:
            check(covering(pc)==[pads[j]],'call range')
            reject(check,covering(pc+1)==[pads[j]],'past call range')
    print(role,'LSDA',len(rows),'ranges, calls',[(hex(x),covering(x)) for x in pcs])
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node)==NODE,'node')
    image = ELFFile(io.BytesIO(node))
    def read(a,n):
        p, = image.address_offsets(a,n)
        return node[p:p+n]
    fdes = {r['start']:r for r in eh_frame_records(node)[1]}
    print('RE-006 #3915',NODE)
    blob = bytearray()
    records = []
    for cfg,vec,it,entry,incoming,table in [
            ('perp',0x59480c0,0x594c310,0x5b118c0,0x5947550,0x937188),
            ('spot',0x594a240,0x594d4d0,0x5b13310,0x5948db0,0x9371a8)]:
        obj = build(cfg)
        check(obj==build(cfg),'two builds')
        print(cfg,'two builds and host tests')
        v = link(obj['high'][1],[0xa32 if cfg=='perp' else 0xca1],'Vec$LT$batch..Entry')
        i = link(obj['high'][1],[0x86b,0xa0c] if cfg=='perp' else [0xb5b,0xc36],'vec..into_iter..IntoIter')
        e = link(obj[v][1],[49,145],'batch..Entry$GT$17')
        live = link(obj[i][1],[65,144],'batch..Incoming$GT$17')
        (p,k,b,local), = obj['expose_input'][1]
        check((p,k,b)==(3,2,-4) and live!=local,'input clone')
        reject(check,local==link(obj[i][1],[65,144],'batch..Incoming$GT$17'),'clone substitution')
        check(link(obj[local][1],[421,1040],'batch..Entry$GT$17')==e,'exposed entry')
        check(link(obj[live][1],[292],'batch..Entry$GT$17')==e,'live entry')
        check(len(obj[live][0])==1129 and len(obj[local][0])==1091,'different extents')
        for role,key,a in [('vector',v,vec),('entry',e,entry),('iterator',i,it),
                           ('exposed',local,incoming),('called',live,incoming)]+[
                               ('journal',name.split('_')[1],a) for name,a,*_ in CASES
                               if name.startswith(cfg)]:
            raw,rels,parts,tab = obj[key]
            row = fdes[a]
            original = read(a,row['end']-a)
            item = compare(a,original,(raw,rels,None),len(blob))
            blob.extend(raw)
            item.update(role=role,symbol=key,cfg=cfg,fde=row)
            if role not in ("entry","journal"):
                item["ranges"] = call_ranges(parts,role,raw)
            if tab:
                item.update(data=tab[0].hex(),links=tab[1])
            if role=='journal':
                address, = [t for _,start,_,_,t in CASES if start==a]
                item['native'] = dispatch(original,a,(read(address,68),[]),address,[],cfg,vec,it)
                item['rust'] = dispatch(raw,0,tab,None,rels,cfg,v,i)
            if role in ('journal','called'):
                item['object_unwind'] = [x.hex() for x in parts]
            else:
                item.update(place(raw,rels,a,original,entry,table,incoming))
                reject(place,raw[:-1],rels,a,original,entry,table,incoming)
                reject(place,bytes([raw[0]^1])+raw[1:],rels,a,original,entry,table,incoming)
                print('placed',len(raw),'bytes',len(rels),'fields')
                if role=='exposed':
                    item['switch'] = switch(tab,key,a,table,read)
                    reject(switch,tab,key,a+1,table,read)
                if role=='iterator':
                    from replay import check_frame
                    reject(check_frame,parts,row,read)
                    cie,fr,lsda = parts
                    check(len(fr)==88 and fr[-4:]==bytes(4) and fr[:4]==struct.pack('<I',84),'CFI')
                    item['original_frame'] = fr.hex()
                    parts = cie,struct.pack('<I',80)+fr[4:-4],lsda
                    print('iterator FDE gap 88 vs 84, recheck without four CFI no-ops')
                item['frame'] = unwind(parts,row,read)
            records.append(item)
    print('14 comparisons,',len(blob),'Rust bytes, 8 placed, 6 unequal extents')
    data = json.dumps(dict(node=NODE,results=records),separators=(',',':'))+'\n'
    for name,raw in [('vector.bin',blob),('vector.json',data.encode())]:
        path = HERE2/name
        if args.write:
            path.write_bytes(raw)
        check(path.read_bytes()==raw,name)


if __name__=='__main__':
    main()
