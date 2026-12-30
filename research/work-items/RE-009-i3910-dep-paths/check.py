"""Resolve secondary Storage data from code, unmodified RELATIVE entries and compiler records."""
import argparse
import copy
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile
from map import HERE, TARGET, mapping, need, reader
from capture import ORDER, digest

sys.path.insert(0,str(Path('tools').resolve()))
import unwind_compare_115 as uc
from byte_progress import compare_data

ID='RE-009-i3910-dep-paths'
PACKET='research/work-items/'+ID+'/'
# Storage scope. Each tuple contains instruction starts in a registered FDE.
SITES={
    0x141adb0:[0x141ae83],0x23378b0:[0x233797d],
    0x26e2a80:[0x26e2b90,0x26e2ba8,0x26e2be1],
    0x3ebe630:[0x3ebe90b],0x3ebe950:[0x3ebec2b],0x3ec15a0:[0x3ec187b],
    0x5c67050:[0x5c674e5,0x5c67500,0x5c6751b],
}
# Used by the redaction and assessment only.
HELD={0x439c57:66,0x43f20f:61,0x44431b:63,0x45010d:33,0x5eae72:33}


def encode(value):
    return (json.dumps(value,indent=2,sort_keys=True)+'\n').encode()


def locations(elf):
    section=elf.get_section_by_name('.rela.dyn')
    need(section['sh_entsize']==24,'ELF64 RELA')
    pointers={}
    fields={}
    for i,(p,k,v) in enumerate(struct.iter_unpack('<QQq',section.data())):
        if k==8:
            need(p not in pointers,'duplicate RELATIVE')
            fields[p]=section['sh_offset']+24*i
            pointers[p]=v
    return pointers,fields


def resolve(elf,raw,extents,compiler):
    """Use whole-function disassembly and parent records. No leaf search."""
    get=reader(elf,raw)
    pointers,fields=locations(elf)
    need(mapping(elf,raw,pointers)==json.loads((HERE/'map.json').read_text(encoding="utf-8")),'build roots')
    lookup={}
    for name,group in compiler['selected'].items():
        for row in group['refs']:
            key=bytes.fromhex(row['parent'])
            need(len(key)==24 and key not in lookup,'distinct parent')
            lookup[key]=(name,row)
    cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail=True
    by_address={}
    seen=set()
    users=[]
    for a,sites in SITES.items():
        n=extents[a]
        src=get('.text',a,n)
        op={op.address:op for op in cs.disasm(src,a)}
        need(sum(x.size for x in op.values())==n,'complete FDE decode')
        users.append(dict(start=a,end=a+n,sha256=digest(src)))
        for pc in sites:
            ins=op[pc]
            need(ins.mnemonic=='lea' and ins.disp_size==4 and len(ins.operands)==2
                 and ins.operands[1].type==capstone.x86.X86_OP_MEM
                 and ins.operands[1].mem.base==capstone.x86.X86_REG_RIP,'RIP-relative LEA')
            slot=pc+ins.size+ins.disp
            value=bytes(get('.data.rel.ro',slot,24))
            need(slot%8==0 and value in lookup,'complete compiler parent')
            name,row=lookup[value]
            need(pointers.get(slot) is not None and slot+8 not in pointers and slot+16 not in pointers,'one pointer')
            leaf=pointers[slot]
            location=fields[slot]
            rela=raw[location:location+24]
            need(struct.unpack('<QQq',rela)==(slot,8,leaf),'ELF64 RELATIVE')
            entry=by_address.setdefault(leaf,dict(address=leaf,role=name,size=row['input_length'],users=[]))
            need(entry['role']==name,'conflicting leaf roles')
            entry['users'].append(dict(start=a,pc=pc,instruction=ins.bytes.hex(),parent=slot,
                     parent_sha256=digest(value),referrer=row['referrer'],rela_file_offset=location,
                     rela=rela.hex()))
            seen.add(value)
    need(seen==set(lookup) and len(by_address)==5,'parent coverage')
    return dict(callers=users,records=[by_address[a] for a in sorted(by_address)])


def capture_inputs():
    compiler=json.loads((HERE/'compiler.json').read_text(encoding="utf-8"))
    body=(HERE/'compiled.bin').read_bytes()
    offsets={}
    current=0
    for name in ORDER:
        spec=compiler['selected'][name]
        source=bytes.fromhex(spec['raw'])
        need(len(source)>0 and body[current:current+len(source)]==source,'source offset')
        offsets[name]=(current,source)
        current+=len(source)
        for f in spec['refs']:
            need((f['kind'],f['field'],f['addend'])==(1,0,0),'ABS64 reference')
            need(f['input_length']==len(source) and digest(source)==f['body_sha256'],'raw section')
            slot,n,line,col=struct.unpack('<QQII',bytes.fromhex(f['parent']))
            need(n==f['length'] and not slot,'pointer and length')
            if name=='std':
                need(f['flags']==2 and len(source)==n and col==0 and line==23,'libstd str extent')
                need(f['rlib_sha256']=='2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95','libstd')
            else:
                need(f['flags']==50 and len(source)==n+1 and source[-1:]==b'\0' and source.count(b'\0')==1,
                     'one complete SHF_STRINGS section')
                need(line and col,'location coordinates')
    need(current==len(body),'unused compiler bytes')
    return compiler,offsets


def assess(raw,elf,pred,offsets,dynamic):
    ro=elf.get_section_by_name('.rodata')
    data=raw[ro['sh_offset']:ro['sh_offset']+ro['sh_size']]
    get=reader(elf,raw)
    records=copy.deepcopy(pred)
    for row in records['records']:
        a=row['address']
        src,expected=offsets[row['role']]
        actual=get('.rodata',a,row['size'])
        need(actual==expected,'leaf mismatch at '+hex(a))
        stats=compare_data(expected,actual,[],dynamic,a)
        need(stats['raw_equal'] and stats['relocation_bytes']==0 and stats['bytes']==len(expected),'data comparison')
        row.update(source_offset=src,source_sha256=digest(expected),target_sha256=digest(actual),
                   occurrences=data.count(expected),raw_equal=len(actual))
    print('byte_progress.compare_data',sum(r['raw_equal'] for r in records['records']),'equal, 0 masked')
    return records


def controls(raw,elf,rows,compiler,offsets):
    get=reader(elf,raw)
    changed=0
    failures=0
    for row in rows['records']:
        name=row['role']
        a,n=row['address'],row['size']
        src=offsets[name][1]
        # Check shifts, truncation, individual bytes and the alternate Cargo spellings.
        for addr,count in [(a-1,n),(a+1,n),(a,n-1)]:
            need(get('.rodata',addr,count)!=src,'shift or truncation accepted')
            failures+=1
        for i in range(n):
            bad=bytearray(src)
            bad[i]^=1
            need(get('.rodata',a,n)!=bad,'damaged byte accepted')
            changed+=1
        if name=='std':
            continue
        alt=compiler['control'][name]
        wrong=bytes.fromhex(alt['raw'])
        need(wrong!=get('.rodata',a,len(wrong)) and len(wrong)!=n,'alternate alias')
        callers={bytes.fromhex(x['parent'])[16:]:bytes.fromhex(x['parent']) for x in alt['refs']}
        for user in row['users']:
            real=get('.data.rel.ro',user['parent'],24)
            other=callers[real[16:]]
            need(other[:8]==real[:8] and other[8:16]!=real[8:16],'alias length')
        print('alternate',name,'matches coordinates but lengths differ',len(wrong)-1,n-1)
    std=[r for r in rows['records'] if r['role']=='std']
    need(len(std)==2 and std[0]['occurrences']==std[1]['occurrences']>1,'multiple std copies')
    for left,right in (std,std[::-1]):
        user,=left['users']
        swapped=struct.pack('<QQq',user['parent'],8,right['address'])
        need(get('.rodata',left['address'],left['size'])==get('.rodata',right['address'],right['size'])
             and swapped!=bytes.fromhex(user['rela']),'duplicate copy control')
    print('both swaps preserve the std payload and fail the observed RELATIVE bindings')
    print('rejected',changed,'single-bit changes and',failures,'shifts or truncations')


def additions(records):
    names={'base64':'base64 encode.rs','rayon':'Rayon slice/mod.rs','shlex':'shlex bytes.rs',
           'std':'Rust buffered writer error'}
    rows=[]
    for r in records['records']:
        a,n,name=r['address'],r['size'],r['role']
        refs=r['users']
        if name=='std':
            basis='Complete 33-byte libstd input section, SimpleMessage length and RELATIVE pointer'
            label=names[name]+' reached by '+hex(refs[0]['start'])
        else:
            basis='Complete rustc SHF_STRINGS input section including NUL, Location length and RELATIVE pointer'
            label=names[name]+' Location path'
        body=dict(path=PACKET+'compiled.bin',encoding='binary',offset=r['source_offset'],length=n,
                  body_sha256=r['source_sha256'])
        rows.append(dict(id='node115-storage-dep-paths-'+format(a,'x'),target='node115',component='storage',
                dependency='rust-std' if name=='std' else 'vendored-crates',address=a,size=n,label=label,
                section='.rodata',boundary_basis=basis,source_kind='rustc 1.95.0 x86-64 unrelocated input section',
                source=body,evidence=PACKET+'records.json',target_body_sha256=r['target_sha256'],relocations=None))
    return dict(windows=[],data_windows=rows,evidence_sha256={
        PACKET+'records.json':digest(encode(records)),PACKET+'compiled.bin':digest((HERE/'compiled.bin').read_bytes())})


def registry(records,extra):
    callers={v['start']:v for v in records['callers']}
    parents={x['parent']:x['parent_sha256'] for r in records['records'] for x in r['users']}
    names={r['id']:r for r in extra['data_windows']}
    copies=set()
    found=set()
    for kind,rows in [('byte','windows'),('data','data_windows')]:
        base=Path('research/'+kind+'-windows.json')
        registry=json.loads(base.read_text(encoding="utf-8"))
        for filename in [base,*map(Path,registry['shards'])]:
            for r in json.loads(filename.read_text(encoding="utf-8")).get(rows,[]):
                if r.get('target')!='node115':
                    continue
                if kind=='byte':
                    q=callers.get(r['start'])
                    if q:
                        need(q['end']==r['end'] and q['sha256']==r['target_body_sha256']
                             and r['component']=='storage' and r.get('dependency'),'registered caller')
                        found.add(r['start'])
                    continue
                if r['address'] in parents:
                    need(r['size']==24 and r['target_body_sha256']==parents[r['address']],'registered parent')
                    found.add(r['address'])
                if r['id'] in names:
                    need(names[r['id']]==r,'changed existing record')
                    copies.add(r['id'])
                else:
                    need(not any(r['address']<w['address']+w['size'] and w['address']<r['address']+r['size']
                                 for w in names.values()),'conflicting registry span')
    need(found==set(callers)|set(parents),'missing registered inputs')
    print('registry',len(callers),'Storage dependency FDEs,',len(parents),'registered parents,',len(copies),
          'existing rows, no conflicting extents')


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--emit',type=Path,help='output directory for reproducible records and additions')
    args=ap.parse_args()
    target=uc.load_target()
    need(digest(target.data)==TARGET,'node #115')
    extents={a:target.fdes[a]['end']-a for a in SITES}
    raw=target.data
    elf=ELFFile(io.BytesIO(raw))
    DYNAMIC={r['r_offset'] for name in ('.rela.dyn','.rela.plt') for r in elf.get_section_by_name(name).iter_relocations()}
    compiler,offsets=capture_inputs()
    print('Linux x86-64 node #115',TARGET)
    ro=elf.get_section_by_name('.rodata')
    forms=[]
    for color in (0x55,0xcc):
        trial=bytearray(raw)
        for a,n in HELD.items():
            off=ro['sh_offset']+a-ro['sh_addr']
            trial[off:off+n]=bytes([color])*n
        hidden=ELFFile(io.BytesIO(trial))
        result=resolve(hidden,trial,extents,compiler)
        print('hidden',hex(color),digest(encode(result)))
        forms.append(result)
        del trial,hidden
    need(forms[0]==forms[1],'different hidden predictions')
    need({v['address']:v['size'] for v in forms[0]['records']}==HELD,'5 input ranges')
    report=assess(raw,elf,forms[0],offsets,DYNAMIC)
    report.update(target=TARGET,prediction_sha256=digest(encode(forms[0])))
    controls(raw,elf,report,compiler,offsets)
    extra=additions(report)
    registry(report,extra)
    for row in report['records']:
        print(hex(row['address']),row['role'],row['raw_equal'],'equal bytes,',len(row['users']),
              'LEAs,',row['occurrences'],'occurrences')
    print('additions',len(extra['data_windows']),'rows,',sum(v['size'] for v in extra['data_windows']),
          'bytes,',digest(encode(extra)))
    if args.emit:
        args.emit.mkdir()
        (args.emit/'records.json').write_bytes(encode(report))
        (args.emit/'additions.json').write_bytes(encode(extra))
    else:
        need((HERE/'records.json').read_bytes()==encode(report),'saved comparison')
